use super::*;
use actual_trash::verify_range;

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
    base: usize,
    flip: Option<usize>,
    pos: u64,
}

impl<'a> Patched<'a> {
    fn new(data: &'a [u8], base: usize, flip: Option<usize>) -> Self {
        Self {
            data,
            base,
            flip,
            pos: base as u64,
        }
    }
}

impl Read for Patched<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let total = self.base + self.data.len();
        let start = self.pos.min(total as u64) as usize;
        let n = buf.len().min(total - start);
        if n == 0 {
            return Ok(0);
        }
        for (dst, idx) in buf[..n].iter_mut().zip(start..start + n) {
            if idx < self.base {
                *dst = 0xaa;
            } else {
                let rel = idx - self.base;
                let mut byte = self.data[rel];
                if self.flip == Some(rel) {
                    byte ^= 1;
                }
                *dst = byte;
            }
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Patched<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let total = (self.base + self.data.len()) as u64;
        let next = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => total.checked_add_signed(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
        };
        self.pos = next.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(self.pos)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, bolero::TypeGenerator)]
enum ReaderOp {
    Start,
    End,
    Current,
    Read,
    Buffered,
    FaultRetry,
    FaultRevisit,
}

struct ReaderFixture {
    body: Vec<u8>,
    frame: Vec<u8>,
}

fn reader_fixture() -> &'static ReaderFixture {
    static FIXTURE: LazyLock<ReaderFixture> = LazyLock::new(|| {
        let (keys, public) = keys();
        let body = payload(29, ENC_END);
        let mut frame = Vec::new();
        // Include padding so SeekableState must validate p_i and skip trailing padding.
        encrypt_with_padding(
            &keys[0],
            public,
            2,
            |n| n + 131,
            body.as_slice(),
            &mut frame,
        )
        .unwrap();
        ReaderFixture { body, frame }
    });
    &FIXTURE
}

fn check_reader_ops(ops: &[(ReaderOp, usize, u8)]) {
    use ReaderOp::*;
    let (keys, public) = keys();
    let fixture = reader_fixture();
    let body = fixture.body.as_slice();
    let (source, arm) = FailReadAfter::controlled(&fixture.frame);
    let (_, mut reader) = decrypt_reader(keys, public, source).unwrap();
    let mut plain = Cursor::new(body);
    let num_chunks = ENC_END.div_ceil(CHUNK);

    for &(op, n, target) in ops {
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
                // Allow reads larger than 4 KiB (up to 64 KiB) to test larger buffers and
                // boundary transitions without allocating 16 MiB per op.
                let size = n.min(65536);
                let mut bytes = vec![0; size];
                let mut expected = vec![0; size];
                let got = reader.read(&mut bytes).unwrap();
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
                // Choose an arbitrary other chunk to fault while loading.
                let step = 1 + usize::from(target) % (num_chunks - 1);
                let next_chunk = (cached + step) % num_chunks;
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
}

#[test]
fn reader_operations_boundaries() {
    use ReaderOp::*;
    for at in ENC_EDGES {
        check_reader_ops(&[
            (Start, at, 0),
            (Read, 0, 0),
            (Buffered, 0, 0),
            (Read, 2, 0),
            (Read, 65536, 0),
            (Buffered, CHUNK, 0),
            (End, 1, 0),
            (Read, 2, 0),
        ]);
    }
    check_reader_ops(&[
        (End, 0, 0),
        (Current, CHUNK + 1, 0),
        (Current, CHUNK - 1, 0),
        (Buffered, 1, 0),
        (Read, 1, 0),
    ]);
    for at in [0, CHUNK, 2 * CHUNK, ENC_END] {
        check_reader_ops(&[
            (Start, at, 0),
            (FaultRevisit, 7, 0),
            (Read, 1, 0),
            (FaultRetry, CHUNK - 1, 1),
            (Buffered, 1, 0),
        ]);
    }
}

#[test]
fn reader_operations_match_plaintext_cursor() {
    let _ = reader_fixture();
    let operand = (0u8..2, produce::<u8>(), produce::<u16>()).map_gen(|(kind, edge, small)| {
        if kind == 0 {
            ENC_EDGES[usize::from(edge) % ENC_EDGES.len()]
        } else {
            usize::from(small)
        }
    });
    let ops = produce_with::<Vec<(ReaderOp, usize, u8)>>()
        .len(1..=10)
        .values((produce::<ReaderOp>(), operand, produce::<u8>()));
    property!(ops).for_each(|ops| check_reader_ops(&ops));
}

// Compute the leaf range [start..end) covered by preorder node `node` in a tree with `leaves` leaves.
fn node_leaf_range(mut leaves: usize, mut node: usize) -> std::ops::Range<usize> {
    let mut first = 0;
    while node > 0 {
        let left = leaves.next_power_of_two() / 2;
        if node < left {
            node -= 1;
            leaves = left;
        } else {
            first += left;
            leaves -= left;
            node -= left;
        }
    }
    first..first + leaves
}

// Multiple Merkle tree shapes: 0, 1, 2, 3, 5, 6, 8, 9 leaves (covering asymmetric splits).
const RANGE_SIG_LENGTHS: [usize; 8] = [
    0,
    17,
    SEGMENT + 1,
    2 * SEGMENT + 17,
    4 * SEGMENT + 5,
    5 * SEGMENT + 3,
    7 * SEGMENT + 11,
    8 * SEGMENT + 1,
];

const RANGE_ENC_SPECS: [(usize, usize); 3] = [(17, 65), (CHUNK + 17, 65), (2 * CHUNK + 17, 131)];

struct RangeFixtures {
    sig_bytes: Vec<u8>,
    sigs: [Vec<u8>; 8],
    enc_bytes: Vec<u8>,
    enc_frames: [(Vec<u8>, Vec<std::ops::Range<usize>>); 3],
}

fn range_fixtures() -> &'static RangeFixtures {
    static FIXTURES: LazyLock<RangeFixtures> = LazyLock::new(|| {
        let (keys, public) = keys();
        let sig_bytes = payload(31, 8 * SEGMENT + 1);
        let sigs = RANGE_SIG_LENGTHS.map(|len| indexed(&keys[0], &sig_bytes[..len]));
        let enc_bytes = payload(37, 2 * CHUNK + 17);
        let enc_frames = RANGE_ENC_SPECS.map(|(len, pad)| {
            let mut frame = Vec::new();
            encrypt_with_padding(
                &keys[0],
                public,
                2,
                |n| n + pad as u64,
                &enc_bytes[..len],
                &mut frame,
            )
            .unwrap();
            let ranges: Vec<_> = ciphertext_chunks(2, len).collect();
            (frame, ranges)
        });
        RangeFixtures {
            sig_bytes,
            sigs,
            enc_bytes,
            enc_frames,
        }
    });
    &FIXTURES
}

#[derive(Clone, Copy, Debug, PartialEq, bolero::TypeGenerator)]
enum RangeDamage {
    Clean,
    TargetData,
    TargetMetadata,
    Unrelated,
}

fn check_signed_range(
    case: usize,
    start: u64,
    length: Option<u64>,
    damage: RangeDamage,
    base_offset: bool,
    node_choice: u8,
) {
    let (_, public) = keys();
    let f = range_fixtures();
    let size = RANGE_SIG_LENGTHS[case];
    let body = &f.sig_bytes[..size];
    let sig = &f.sigs[case];
    let file_base = if base_offset { 13 } else { 0 };
    let sig_base = if base_offset { 7 } else { 0 };

    let end = length.map_or(size as u64, |n| start.saturating_add(n));
    let valid = start <= end && end <= size as u64;
    let nonempty = valid && start < end;

    let mut file_flip = None;
    let mut sig_flip = None;
    let mut expected_fail = false;
    let mut stop = end.min(size as u64) as usize;

    if nonempty {
        let start_leaf = start as usize / SEGMENT;
        let end_leaf = (stop - 1) / SEGMENT;
        let leaves = size.div_ceil(SEGMENT);
        match damage {
            RangeDamage::Clean => {}
            RangeDamage::TargetData => {
                // Corrupt the last byte of the last requested leaf (even outside the requested slice).
                let leaf_end = ((end_leaf + 1) * SEGMENT).min(size);
                file_flip = Some(leaf_end - 1);
                stop = (end_leaf * SEGMENT).max(start as usize);
                expected_fail = true;
            }
            RangeDamage::TargetMetadata => {
                // Corrupt an internal outboard node whose subtree intersects the requested leaves.
                let nodes = leaves.saturating_sub(1);
                if nodes > 0 {
                    let on_path: Vec<usize> = (0..nodes)
                        .filter(|&n| {
                            let r = node_leaf_range(leaves, n);
                            r.start <= end_leaf && r.end > start_leaf
                        })
                        .collect();
                    let node = on_path[usize::from(node_choice) % on_path.len()];
                    let r = node_leaf_range(leaves, node);
                    // Wait: every leaf in `r` traverses `node` EXCEPT note that a node verifies its two
                    // children; corrupting a byte in `node` fails the FIRST requested leaf that visits `node`!
                    let first_affected = r.start.max(start_leaf);
                    stop = (first_affected * SEGMENT).max(start as usize);
                    sig_flip = Some(OUTBOARD + node * NODE + usize::from(node_choice) % NODE);
                    expected_fail = true;
                }
            }
            RangeDamage::Unrelated => {
                // Corrupt an off-path outboard node (or an unrequested leaf): must STILL SUCCEED!
                let nodes = leaves.saturating_sub(1);
                let off_path: Vec<usize> = (0..nodes)
                    .filter(|&n| {
                        let r = node_leaf_range(leaves, n);
                        r.end <= start_leaf || r.start > end_leaf
                    })
                    .collect();
                if !off_path.is_empty() {
                    let node = off_path[usize::from(node_choice) % off_path.len()];
                    sig_flip = Some(OUTBOARD + node * NODE);
                } else if start_leaf > 0 {
                    file_flip = Some(0);
                } else if end_leaf + 1 < leaves {
                    file_flip = Some(size - 1);
                }
            }
        }
    }

    let mut out = Vec::new();
    let result = verify_range(
        public,
        Patched::new(body, file_base, file_flip),
        Patched::new(sig, sig_base, sig_flip),
        start,
        length,
        &mut out,
    );
    if !valid {
        assert!(matches!(result, Err(Error::InvalidLength)));
        assert!(out.is_empty());
    } else if expected_fail {
        assert!(matches!(result, Err(Error::InvalidSignature)));
        assert!(out == body[start as usize..stop]);
    } else {
        assert!(std::ptr::eq(result.unwrap(), &public[0]));
        assert!(out == body[start as usize..stop]);
    }
}

fn check_encrypted_range(
    case: usize,
    start: u64,
    length: Option<u64>,
    damage: RangeDamage,
    base_offset: bool,
) {
    let (keys, public) = keys();
    let f = range_fixtures();
    let (size, pad) = RANGE_ENC_SPECS[case];
    let body = &f.enc_bytes[..size];
    let (frame, chunk_ranges) = &f.enc_frames[case];
    let base = if base_offset { 19 } else { 0 };

    let end = length.map_or(size as u64, |n| start.saturating_add(n));
    let valid = start <= end && end <= size as u64;
    let nonempty = valid && start < end;

    let mut flip = None;
    let mut expected_fail = false;
    let mut stop = end.min(size as u64) as usize;

    if nonempty {
        let start_chunk = start as usize / CHUNK;
        let end_chunk = (stop - 1) / CHUNK;
        match damage {
            RangeDamage::Clean => {}
            RangeDamage::TargetData => {
                flip = Some(chunk_ranges[end_chunk].end - 1);
                stop = (end_chunk * CHUNK).max(start as usize);
                expected_fail = true;
            }
            RangeDamage::TargetMetadata => {
                if end_chunk > 0 {
                    // Corrupt chunk header of `end_chunk`.
                    flip = Some(chunk_ranges[end_chunk].start - CHUNK_HEADER);
                    stop = (end_chunk * CHUNK).max(start as usize);
                    expected_fail = true;
                }
            }
            RangeDamage::Unrelated => {
                // Corrupt padding (always present since pad > 0) or an unread chunk: must SUCCEED!
                let pad_pos = body_end(2, size);
                if start_chunk > 0 {
                    flip = Some(chunk_ranges[0].start);
                } else if pad > 0 {
                    flip = Some(pad_pos);
                }
            }
        }
    }

    let (_, mut reader) = decrypt_reader(keys, public, Patched::new(frame, base, flip)).unwrap();
    let seek = reader.seek(SeekFrom::Start(start));
    if start > size as u64 {
        assert_eq!(seek.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        return;
    }
    assert_eq!(seek.unwrap(), start);
    let mut out = Vec::new();
    let result = reader
        .take(length.unwrap_or(u64::MAX))
        .read_to_end(&mut out);
    if expected_fail {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    } else {
        assert_eq!(result.unwrap(), stop - start as usize);
    }
    assert!(out == body[start as usize..stop]);
}

fn select_range_bound(size: usize, unit: usize, mode: u8, pos: usize) -> u64 {
    match mode % 8 {
        0 => 0,
        1 => 1,
        2 => unit.saturating_sub(1) as u64,
        3 => unit as u64,
        4 => size.saturating_sub(1) as u64,
        5 => size as u64,
        6 => size as u64 + 1,
        _ => {
            if pos & 1 == 0 {
                index(pos, size + 2) as u64
            } else {
                u64::MAX
            }
        }
    }
}

fn range_inputs()
-> impl ValueGenerator<Output = (u8, RangeDamage, bool, bool, u8, u8, u8, usize, usize)> {
    (
        0u8..RANGE_SIG_LENGTHS.len() as u8,
        produce::<RangeDamage>(),
        produce::<bool>(),
        produce::<bool>(),
        produce::<u8>(),
        produce::<u8>(),
        produce::<u8>(),
        positions(),
        positions(),
    )
}

#[test]
fn short_inputs_cover_range_cases() {
    let cases = short_cases::<5, _>((
        0u8..RANGE_SIG_LENGTHS.len() as u8,
        produce::<RangeDamage>(),
        produce::<bool>(),
        produce::<bool>(),
    ));
    use RangeDamage::*;
    for d in [Clean, TargetData, TargetMetadata, Unrelated] {
        assert!(cases.iter().any(|&(_, dm, ..)| dm == d), "missing {d:?}");
    }
    for to_end in [false, true] {
        assert!(cases.iter().any(|&(_, _, te, _)| te == to_end));
    }
    for base in [false, true] {
        assert!(cases.iter().any(|&(_, _, _, b)| b == base));
    }
}

#[test]
fn encrypted_and_signed_ranges_boundaries() {
    use RangeDamage::*;
    for (case, &len) in RANGE_SIG_LENGTHS.iter().enumerate() {
        let size = len as u64;
        for damage in [Clean, TargetData, TargetMetadata, Unrelated] {
            check_signed_range(case, 0, None, damage, false, 0);
            check_signed_range(case, size, Some(0), damage, true, 0);
            if size >= SEGMENT as u64 {
                check_signed_range(case, SEGMENT as u64 - 1, Some(2), damage, true, 1);
            }
        }
        check_signed_range(case, 1, Some(u64::MAX), Clean, false, 0);
        check_signed_range(case, size + 1, Some(0), Clean, false, 0);
    }
    for (case, &(len, _)) in RANGE_ENC_SPECS.iter().enumerate() {
        let size = len as u64;
        for damage in [Clean, TargetData, TargetMetadata, Unrelated] {
            check_encrypted_range(case, 0, None, damage, false);
            check_encrypted_range(case, size, Some(0), damage, true);
            if size >= CHUNK as u64 {
                check_encrypted_range(case, CHUNK as u64 - 1, Some(2), damage, true);
            }
        }
        check_encrypted_range(case, 1, Some(u64::MAX), Clean, false);
        check_encrypted_range(case, size + 1, Some(0), Clean, false);
    }
}

#[test]
fn encrypted_and_signed_ranges_match_the_requested_slice() {
    let _ = range_fixtures();
    property!(range_inputs()).for_each(
        |(
            case,
            damage,
            to_end,
            base_offset,
            start_mode,
            len_mode,
            node_choice,
            start_pos,
            len_pos,
        )| {
            let s_case = usize::from(case);
            let s_size = RANGE_SIG_LENGTHS[s_case];
            let s_start = select_range_bound(s_size, SEGMENT, start_mode, start_pos);
            let s_len = (!to_end).then(|| select_range_bound(s_size, SEGMENT, len_mode, len_pos));
            check_signed_range(s_case, s_start, s_len, damage, base_offset, node_choice);

            let e_case = s_case % RANGE_ENC_SPECS.len();
            let e_size = RANGE_ENC_SPECS[e_case].0;
            let e_start = select_range_bound(e_size, CHUNK, start_mode, start_pos);
            let e_len = (!to_end).then(|| select_range_bound(e_size, CHUNK, len_mode, len_pos));
            check_encrypted_range(e_case, e_start, e_len, damage, base_offset);
        },
    );
}
