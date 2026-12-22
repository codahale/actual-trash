use super::*;
use actual_trash::verify_range;

const END: usize = 2 * SEGMENT + 17;
const EDGES: [usize; 12] = [
    0,
    1,
    SEGMENT - 1,
    SEGMENT,
    SEGMENT + 1,
    2 * SEGMENT - 1,
    2 * SEGMENT,
    2 * SEGMENT + 1,
    END - 1,
    END,
    END + 1,
    usize::MAX,
];

#[test]
fn reader_operations_match_plaintext_cursor() {
    use std::cell::RefCell;

    // Arm a single read failure after opening the message and warming the cache.
    struct Source<'a>(&'a RefCell<FailReadAfter<'a>>);

    impl io::Read for Source<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.borrow_mut().read(buf)
        }
    }

    impl Seek for Source<'_> {
        fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
            self.0.borrow_mut().seek(from)
        }
    }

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
    let body = payload(29, END);
    let mut frame = Vec::new();
    encrypt(&keys[0], &public, body.as_slice(), Cursor::new(&mut frame)).unwrap();
    let check = |ops: &[(Op, usize)]| {
        let source = RefCell::new(FailReadAfter(Cursor::new(frame.as_slice()), usize::MAX));
        let (_, mut reader) = decrypt_reader(&keys, &public, Source(&source)).unwrap();
        let mut plain = Cursor::new(body.as_slice());
        for &(op, n) in ops {
            let remaining = SEGMENT - plain.position() as usize % SEGMENT;
            match op {
                Start | End | Current => {
                    let from = match op {
                        Start => SeekFrom::Start(n as u64),
                        End => SeekFrom::End(-(n as i64)),
                        _ => SeekFrom::Current(n as i64 - SEGMENT as i64),
                    };
                    // Cursor allows seeks past EOF. DecryptReader rejects them.
                    let previous = plain.position();
                    match plain.seek(from) {
                        Ok(pos) if pos <= END as u64 => assert_eq!(reader.seek(from).unwrap(), pos),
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
                    if plain.position() == END as u64 {
                        plain.rewind().unwrap();
                        reader.rewind().unwrap();
                    }
                    let cached = plain.position() as usize / SEGMENT;
                    let start = (cached + 1) % END.div_ceil(SEGMENT) * SEGMENT;
                    let len = (END - start).min(SEGMENT);
                    reader.fill_buf().unwrap();
                    reader.seek(SeekFrom::Start(start as u64)).unwrap();
                    // A cache miss reads the 28 nodes on the path, then the leaf.
                    source.borrow_mut().1 = 28 * 128 + n % len;
                    let mut byte = [0x55];
                    assert_eq!(
                        reader.read(&mut byte).unwrap_err().kind(),
                        io::ErrorKind::Other
                    );
                    assert_eq!(byte, [0x55]);
                    assert_eq!(reader.stream_position().unwrap(), start as u64);
                    // A partial load may have overwritten the old buffer. Check
                    // from its first byte even if the original seek was mid-leaf.
                    let resume = if matches!(op, FaultRevisit) {
                        let old = (cached * SEGMENT) as u64;
                        reader.seek(SeekFrom::Start(old)).unwrap();
                        old
                    } else {
                        start as u64
                    };
                    plain.set_position(resume);
                    let buf = plain.fill_buf().unwrap();
                    assert!(reader.fill_buf().unwrap() == &buf[..buf.len().min(SEGMENT)]);
                }
            }
            assert_eq!(reader.stream_position().unwrap(), plain.position());
        }
    };
    for at in EDGES {
        check(&[
            (Start, at),
            (Read, 0),
            (Buffered, 0),
            (Read, 2),
            (Buffered, SEGMENT),
            (End, 1),
            (Read, 2),
        ]);
    }
    check(&[
        (End, 0),
        (Current, SEGMENT + 1),
        (Current, SEGMENT - 1),
        (Buffered, 1),
        (Read, 1),
    ]);
    for at in [0, SEGMENT, 2 * SEGMENT, END] {
        check(&[
            (Start, at),
            (FaultRevisit, 7),
            (Read, 1),
            (FaultRetry, SEGMENT - 1),
            (Buffered, 1),
        ]);
    }
    let ops = produce_with::<Vec<(Op, usize)>>().len(1..=16).values((
        produce::<Op>(),
        bolero::one_of((one_value_of(EDGES), 0..=4096)),
    ));
    property!(ops).for_each(|ops| check(&ops));
}

#[test]
fn encrypted_and_signed_ranges_match_the_requested_slice() {
    let (keys, public) = keys();
    let body = payload(31, END);
    let signature = indexed(&keys[0], &body);
    let mut frame = Vec::new();
    encrypt(&keys[0], &public, body.as_slice(), Cursor::new(&mut frame)).unwrap();
    let check = |start: u64, length: Option<u64>, change: bool| {
        let end = length.map_or(END as u64, |n| start.saturating_add(n));
        let valid = start <= end && end <= END as u64;
        let mut file = body.clone();
        let mut message = frame.clone();
        let damaged = change && valid && start < end;
        let mut stop = end.min(END as u64) as usize;
        if damaged {
            // Change the last byte of the last requested leaf, even when
            // that byte falls outside the requested slice.
            let leaf = (stop - 1) / SEGMENT;
            let at = ((leaf + 1) * SEGMENT).min(END) - 1;
            file[at] ^= 1;
            message[6757 + tree_nodes(leaf + 1) * 128 + at] ^= 1;
            stop = (leaf * SEGMENT).max(start as usize);
        }
        let mut out = Vec::new();
        let result = verify_range(
            &public,
            Cursor::new(&file),
            &mut [Cursor::new(&signature)],
            1,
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
                assert_eq!(result.unwrap(), [&public[0]]);
            }
            assert!(out == body[start as usize..stop]);
        }

        let (_, mut reader) = decrypt_reader(&keys, &public, Cursor::new(message)).unwrap();
        let seek = reader.seek(SeekFrom::Start(start));
        if start > END as u64 {
            assert_eq!(seek.unwrap_err().kind(), io::ErrorKind::InvalidInput);
            return;
        }
        assert_eq!(seek.unwrap(), start);
        out.clear();
        let result = reader
            .take(length.unwrap_or(u64::MAX))
            .read_to_end(&mut out);
        if damaged {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        } else {
            // Read::take stops at EOF even when its limit is larger.
            assert_eq!(result.unwrap(), stop - start as usize);
        }
        assert!(out == body[start as usize..stop]);
    };
    for at in EDGES {
        check(at as u64, Some(0), false);
        check(at as u64, Some(2), false);
    }
    for changed in [false, true] {
        check(0, None, changed);
        check(SEGMENT as u64 - 1, Some(2), changed);
        check(END as u64 - 1, Some(1), changed);
    }
    check(1, Some(u64::MAX), false);
    let inputs = (
        one_value_of(EDGES),
        one_value_of(EDGES),
        produce::<bool>(),
        produce::<bool>(),
    );
    property!(inputs).for_each(|(start, len, to_end, change)| {
        check(start as u64, (!to_end).then_some(len as u64), change);
    });
}
