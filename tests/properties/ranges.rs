use super::*;
use actual_trash::verify_range;

const SIG_END: usize = 2 * SEGMENT + 17;
const SIG_EDGES: [usize; 12] = [
    0,
    1,
    SEGMENT - 1,
    SEGMENT,
    SEGMENT + 1,
    2 * SEGMENT - 1,
    2 * SEGMENT,
    2 * SEGMENT + 1,
    SIG_END - 1,
    SIG_END,
    SIG_END + 1,
    usize::MAX,
];

const ENC_END: usize = 2 * CHUNK + 17;
const ENC_EDGES: [usize; 12] = [
    0,
    1,
    CHUNK - 1,
    CHUNK,
    CHUNK + 1,
    2 * CHUNK - 1,
    2 * CHUNK,
    2 * CHUNK + 1,
    ENC_END - 1,
    ENC_END,
    ENC_END + 1,
    usize::MAX,
];

struct Patched<'a> {
    data: &'a [u8],
    flip: Option<usize>,
    pos: u64,
}

impl<'a> Patched<'a> {
    fn new(data: &'a [u8], flip: Option<usize>) -> Self {
        Self { data, flip, pos: 0 }
    }
}

impl Read for Patched<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let start = self.pos.min(self.data.len() as u64) as usize;
        let n = buf.len().min(self.data.len() - start);
        if n == 0 {
            return Ok(0);
        }
        buf[..n].copy_from_slice(&self.data[start..start + n]);
        if let Some(at) = self.flip
            && at >= start
            && at < start + n
        {
            buf[at - start] ^= 1;
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Patched<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => (self.data.len() as u64).checked_add_signed(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
        };
        self.pos = next.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(self.pos)
    }
}

#[test]
fn reader_operations_match_plaintext_cursor() {
    #[derive(Clone, Copy, Debug, bolero::TypeGenerator)]
    enum Op {
        Start,
        End,
        Current,
        Read,
        Buffered,
        FaultRetry,
        FaultRevisit,
    }
    use Op::*;

    let (keys, public) = keys();
    let body = payload(29, ENC_END);
    let mut frame = Vec::new();
    encrypt(&keys[0], &public, body.as_slice(), &mut frame).unwrap();
    let check = |ops: &[(Op, usize)]| {
        let (source, arm) = FailReadAfter::controlled(&frame);
        let (_, mut reader) = decrypt_reader(&keys, &public, source).unwrap();
        let mut plain = Cursor::new(body.as_slice());
        for &(op, n) in ops {
            let remaining = CHUNK - plain.position() as usize % CHUNK;
            match op {
                Start | End | Current => {
                    let from = match op {
                        Start => SeekFrom::Start(n as u64),
                        End => SeekFrom::End(-(n as i64)),
                        _ => SeekFrom::Current(n as i64 - CHUNK as i64),
                    };
                    // Cursor allows seeks past EOF. DecryptReader rejects them.
                    let previous = plain.position();
                    match plain.seek(from) {
                        Ok(pos) if pos <= ENC_END as u64 => {
                            assert_eq!(reader.seek(from).unwrap(), pos)
                        }
                        _ => {
                            plain.set_position(previous);
                            assert_eq!(
                                reader.seek(from).unwrap_err().kind(),
                                io::ErrorKind::InvalidInput
                            );
                        }
                    }
                }
                Read => {
                    let mut bytes = [0; 4096];
                    let mut expected = [0; 4096];
                    let size = n.min(bytes.len());
                    let got = reader.read(&mut bytes[..size]).unwrap();
                    let want = plain.read(&mut expected[..size.min(remaining)]).unwrap();
                    assert_eq!(got, want);
                    assert_eq!(&bytes[..got], &expected[..want]);
                }
                Buffered => {
                    let buf = plain.fill_buf().unwrap();
                    let len = remaining.min(buf.len());
                    assert!(reader.fill_buf().unwrap() == &buf[..len]);
                    plain.consume(n.min(len));
                    reader.consume(n.min(len));
                }
                FaultRetry | FaultRevisit => {
                    if plain.position() == ENC_END as u64 {
                        plain.rewind().unwrap();
                        reader.rewind().unwrap();
                    }
                    let cached = plain.position() as usize / CHUNK;
                    let next_chunk = (cached + 1) % ENC_END.div_ceil(CHUNK);
                    let start = next_chunk * CHUNK;
                    let len = (ENC_END - start).min(CHUNK);
                    reader.fill_buf().unwrap();
                    reader.seek(SeekFrom::Start(start as u64)).unwrap();
                    // Chunks i >= 1 have a 4656-byte chunk header before the ciphertext.
                    let prefix = if next_chunk == 0 { 0 } else { CHUNK_HEADER };
                    arm(prefix + n % len);
                    let mut byte = [0x55];
                    assert_eq!(
                        reader.read(&mut byte).unwrap_err().kind(),
                        io::ErrorKind::Other
                    );
                    assert_eq!(byte, [0x55]);
                    assert_eq!(reader.stream_position().unwrap(), start as u64);
                    // A partial load may have overwritten the old buffer. Check
                    // from its first byte even if the original seek was mid-chunk.
                    let resume = if matches!(op, FaultRevisit) {
                        let old = (cached * CHUNK) as u64;
                        reader.seek(SeekFrom::Start(old)).unwrap();
                        old
                    } else {
                        start as u64
                    };
                    plain.set_position(resume);
                    let buf = plain.fill_buf().unwrap();
                    assert!(reader.fill_buf().unwrap() == &buf[..buf.len().min(CHUNK)]);
                }
            }
            assert_eq!(reader.stream_position().unwrap(), plain.position());
        }
    };
    for at in ENC_EDGES {
        check(&[
            (Start, at),
            (Read, 0),
            (Buffered, 0),
            (Read, 2),
            (Buffered, CHUNK),
            (End, 1),
            (Read, 2),
        ]);
    }
    check(&[
        (End, 0),
        (Current, CHUNK + 1),
        (Current, CHUNK - 1),
        (Buffered, 1),
        (Read, 1),
    ]);
    for at in [0, CHUNK, 2 * CHUNK, ENC_END] {
        check(&[
            (Start, at),
            (FaultRevisit, 7),
            (Read, 1),
            (FaultRetry, CHUNK - 1),
            (Buffered, 1),
        ]);
    }
    let ops = produce_with::<Vec<(Op, usize)>>().len(1..=10).values((
        produce::<Op>(),
        bolero::one_of((one_value_of(ENC_EDGES), 0..=4096)),
    ));
    property!(ops).for_each(|ops| check(&ops));
}

#[test]
fn encrypted_and_signed_ranges_match_the_requested_slice() {
    let (keys, public) = keys();
    let enc_body = payload(31, ENC_END);
    let sig_body = &enc_body[..SIG_END];
    let signature = indexed(&keys[0], sig_body);
    let mut frame = Vec::new();
    encrypt(&keys[0], &public, enc_body.as_slice(), &mut frame).unwrap();
    let chunk_ranges: Vec<_> = ciphertext_chunks(1, ENC_END).collect();

    let check_signed = |start: u64, length: Option<u64>, change: bool| {
        let end = length.map_or(SIG_END as u64, |n| start.saturating_add(n));
        let valid = start <= end && end <= SIG_END as u64;
        let damaged = change && valid && start < end;
        let mut stop = end.min(SIG_END as u64) as usize;
        let flip = damaged.then(|| {
            // Change the last byte of the last requested leaf, even when
            // that byte falls outside the requested slice.
            let leaf = (stop - 1) / SEGMENT;
            let leaf_end = ((leaf + 1) * SEGMENT).min(SIG_END);
            stop = (leaf * SEGMENT).max(start as usize);
            leaf_end - 1
        });
        let mut out = Vec::new();
        let result = verify_range(
            &public,
            Patched::new(sig_body, flip),
            Cursor::new(&signature),
            start,
            length,
            &mut out,
        );
        if !valid {
            assert!(matches!(result, Err(Error::InvalidLength)));
            assert!(out.is_empty());
        } else {
            if damaged {
                assert!(matches!(result, Err(Error::InvalidSignature)));
            } else {
                assert!(std::ptr::eq(result.unwrap(), &public[0]));
            }
            assert!(out == sig_body[start as usize..stop]);
        }
    };

    let check_encrypted = |start: u64, length: Option<u64>, change: bool| {
        let end = length.map_or(ENC_END as u64, |n| start.saturating_add(n));
        let valid = start <= end && end <= ENC_END as u64;
        let damaged = change && valid && start < end;
        let mut stop = end.min(ENC_END as u64) as usize;
        let flip = damaged.then(|| {
            // Change the last ciphertext byte of the last requested chunk.
            let chunk = (stop - 1) / CHUNK;
            stop = (chunk * CHUNK).max(start as usize);
            chunk_ranges[chunk].end - 1
        });
        let (_, mut reader) = decrypt_reader(&keys, &public, Patched::new(&frame, flip)).unwrap();
        let seek = reader.seek(SeekFrom::Start(start));
        if start > ENC_END as u64 {
            assert_eq!(seek.unwrap_err().kind(), io::ErrorKind::InvalidInput);
            return;
        }
        assert_eq!(seek.unwrap(), start);
        let mut out = Vec::new();
        let result = reader
            .take(length.unwrap_or(u64::MAX))
            .read_to_end(&mut out);
        if damaged {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        } else {
            // Read::take stops at EOF even when its limit is larger.
            assert_eq!(result.unwrap(), stop - start as usize);
        }
        assert!(out == enc_body[start as usize..stop]);
    };

    for at in SIG_EDGES {
        check_signed(at as u64, Some(0), false);
        check_signed(at as u64, Some(2), false);
    }
    for at in ENC_EDGES {
        check_encrypted(at as u64, Some(0), false);
        check_encrypted(at as u64, Some(2), false);
    }
    for changed in [false, true] {
        check_signed(0, None, changed);
        check_signed(SEGMENT as u64 - 1, Some(2), changed);
        check_signed(SIG_END as u64 - 1, Some(1), changed);
        check_encrypted(0, None, changed);
        check_encrypted(CHUNK as u64 - 1, Some(2), changed);
        check_encrypted(ENC_END as u64 - 1, Some(1), changed);
    }
    check_signed(1, Some(u64::MAX), false);
    check_encrypted(1, Some(u64::MAX), false);

    let inputs = (
        0..ENC_EDGES.len(),
        0..ENC_EDGES.len(),
        produce::<bool>(),
        produce::<bool>(),
    );
    property!(inputs).for_each(|(start_i, len_i, to_end, change)| {
        let s_len = (!to_end).then_some(SIG_EDGES[len_i] as u64);
        check_signed(SIG_EDGES[start_i] as u64, s_len, change);
        let e_len = (!to_end).then_some(ENC_EDGES[len_i] as u64);
        check_encrypted(ENC_EDGES[start_i] as u64, e_len, change);
    });
}
