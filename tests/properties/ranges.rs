use super::*;
use actual_trash::{VerifiedReader, verify_range};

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

#[derive(Clone)]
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum ReaderOp {
    Start,
    End,
    Current,
    Read,
    Buffered,
    FaultRetry,
    FaultRevisit,
}

fn reader_op_strategy() -> impl Strategy<Value = ReaderOp> {
    prop_oneof![
        Just(ReaderOp::Start),
        Just(ReaderOp::End),
        Just(ReaderOp::Current),
        Just(ReaderOp::Read),
        Just(ReaderOp::Buffered),
        Just(ReaderOp::FaultRetry),
        Just(ReaderOp::FaultRevisit),
    ]
}

struct ReaderFixture {
    body: Vec<u8>,
    frame: Vec<u8>,
    signature: Vec<u8>,
}

fn reader_fixture() -> &'static ReaderFixture {
    static FIXTURE: LazyLock<ReaderFixture> = LazyLock::new(|| {
        let (sk, _, _, recipients) = keys();
        let body = payload(29, ENC_END);
        let mut frame = Vec::new();
        // Mandatory Padmé adds trailing padding that SeekableState must skip.
        encrypt(sk, recipients, body.as_slice(), &mut frame).unwrap();
        ReaderFixture {
            signature: indexed(sk, &body),
            body,
            frame,
        }
    });
    &FIXTURE
}

fn check_reader_ops(ops: &[(ReaderOp, usize, u8)]) {
    let (_, receivers, senders, _) = keys();
    let fixture = reader_fixture();
    let body = fixture.body.as_slice();
    let (source, arm) = FailReadAfter::controlled(&fixture.frame);
    let (_, reader) = decrypt_reader(receivers, senders, source).unwrap();
    exercise_reader(ops, reader, |nodes, len, n| {
        arm(n % (nodes + CHUNK_HEADER + len));
    });

    let (file, arm_file) = FailReadAfter::controlled(body);
    let (sig, arm_sig) = FailReadAfter::controlled(&fixture.signature);
    let (_, reader) = VerifiedReader::open(senders, file, sig).unwrap();
    exercise_reader(ops, reader, |nodes, len, n| {
        let at = n % (nodes + len);
        if at < nodes {
            arm_sig(at);
        } else {
            arm_file(at - nodes);
        }
    });
}

fn exercise_reader(
    ops: &[(ReaderOp, usize, u8)],
    mut reader: impl BufRead + Seek,
    arm: impl Fn(usize, usize, usize),
) {
    use ReaderOp::*;
    let mut plain = Cursor::new(reader_fixture().body.as_slice());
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
                // Cursor allows seeks past EOF. Both authenticated readers reject them.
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
                // boundary transitions without allocating 1 MiB per op.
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
                // All three chunks share the cached root pair. Only a move
                // from chunk 2 back to the left subtree needs another node.
                let nodes = usize::from(cached == 2);
                arm(nodes * NODE, len, n);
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
    let operand = prop_oneof![
        prop::sample::select(&ENC_EDGES[..]),
        0usize..=usize::from(u16::MAX),
    ];
    let ops = prop::collection::vec((reader_op_strategy(), operand, any::<u8>()), 1..=10);
    proptest!(proptest_config(64, file!()), |(ops in ops)| {
        check_reader_ops(&ops);
    });
}

// Multiple Merkle tree shapes: 0, 1, 2, 3, 5, 6, 8, 9 leaves (covering asymmetric splits).
const RANGE_SIG_LENGTHS: [usize; 8] = [
    0,
    17,
    CHUNK + 1,
    2 * CHUNK + 17,
    4 * CHUNK + 5,
    5 * CHUNK + 3,
    7 * CHUNK + 11,
    8 * CHUNK + 1,
];

const RANGE_ENC_SPECS: [usize; 4] = [17, CHUNK + 17, 2 * CHUNK + 17, 4 * CHUNK + 17];

type EncFrameFixture = (
    Vec<u8>,
    Vec<std::ops::Range<usize>>,
    Vec<(std::ops::Range<usize>, std::ops::Range<usize>)>,
);

struct RangeFixtures {
    sig_bytes: Vec<u8>,
    sigs: [Vec<u8>; 8],
    enc_bytes: Vec<u8>,
    enc_frames: [EncFrameFixture; 4],
}

fn range_fixtures() -> &'static RangeFixtures {
    static FIXTURES: LazyLock<RangeFixtures> = LazyLock::new(|| {
        let (sk, _, _, recipients) = keys();
        let sig_bytes = payload(31, 8 * CHUNK + 1);
        let sigs = RANGE_SIG_LENGTHS.map(|len| indexed(sk, &sig_bytes[..len]));
        let enc_bytes = payload(37, 4 * CHUNK + 17);
        let enc_frames = RANGE_ENC_SPECS.map(|len| {
            let mut frame = Vec::new();
            encrypt(sk, recipients, &enc_bytes[..len], &mut frame).unwrap();
            let ranges: Vec<_> = ciphertext_chunks(MIN_PADDED_RECIPIENTS, len).collect();
            let nodes = inline_node_ranges(MIN_PADDED_RECIPIENTS, len);
            (frame, ranges, nodes)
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum RangeDamage {
    Clean,
    TargetData,
    TargetMetadata,
    Unrelated,
}

fn range_damage_strategy() -> impl Strategy<Value = RangeDamage> {
    prop_oneof![
        Just(RangeDamage::Clean),
        Just(RangeDamage::TargetData),
        Just(RangeDamage::TargetMetadata),
        Just(RangeDamage::Unrelated),
    ]
}

fn check_signed_range(
    case: usize,
    start: u64,
    length: Option<u64>,
    damage: RangeDamage,
    base_offset: bool,
    node_choice: u8,
) {
    let (_, _, senders, _) = keys();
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
        let start_leaf = start as usize / CHUNK;
        let end_leaf = (stop - 1) / CHUNK;
        let leaves = size.div_ceil(CHUNK);
        match damage {
            RangeDamage::Clean => {}
            RangeDamage::TargetData => {
                // Corrupt the last byte of the last requested leaf (even outside the requested slice).
                let leaf_end = ((end_leaf + 1) * CHUNK).min(size);
                file_flip = Some(leaf_end - 1);
                stop = (end_leaf * CHUNK).max(start as usize);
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
                    // Every leaf in `r` traverses `node`, so corrupting a byte in `node` fails
                    // on the first requested leaf in `r`.
                    let first_affected = r.start.max(start_leaf);
                    stop = (first_affected * CHUNK).max(start as usize);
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

    let file = Patched::new(body, file_base, file_flip);
    let index = Patched::new(sig, sig_base, sig_flip);
    let mut out = Vec::new();
    let result = verify_range(
        senders,
        file.clone(),
        index.clone(),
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
        let verified = result.unwrap();
        assert!(std::ptr::eq(verified.signer, &senders[0]));
        assert_eq!(verified.file_len, size as u64);
        assert!(out == body[start as usize..stop]);
    }

    // All edits are in leaves or outboard nodes. Opening must succeed even
    // when the first read will fail authentication.
    let (verified, reader) = VerifiedReader::open(senders, file, index).unwrap();
    assert!(std::ptr::eq(verified.signer, &senders[0]));
    assert_eq!(verified.file_len, size as u64);
    check_reader_range(reader, body, start, length, stop, expected_fail);
}

fn check_encrypted_range(
    case: usize,
    start: u64,
    length: Option<u64>,
    damage: RangeDamage,
    base_offset: bool,
    node_choice: u8,
) {
    let (_, receivers, senders, _) = keys();
    let f = range_fixtures();
    let size = RANGE_ENC_SPECS[case];
    let pad = padding_len(MIN_PADDED_RECIPIENTS, size);
    let body = &f.enc_bytes[..size];
    let (frame, chunk_ranges, nodes) = &f.enc_frames[case];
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
                // Corrupt either an on-path inline tree node or `end_chunk`'s chunk header.
                let on_path: Vec<_> = nodes
                    .iter()
                    .filter(|(_, r)| r.start <= end_chunk && r.end > start_chunk)
                    .collect();
                if !on_path.is_empty() && !node_choice.is_multiple_of(2) {
                    let (node_range, leaf_range) =
                        on_path[usize::from(node_choice / 2) % on_path.len()];
                    let first_affected = leaf_range.start.max(start_chunk);
                    stop = (first_affected * CHUNK).max(start as usize);
                    flip = Some(node_range.start + usize::from(node_choice) % NODE);
                } else {
                    flip = Some(chunk_ranges[end_chunk].start - CHUNK_HEADER);
                    stop = (end_chunk * CHUNK).max(start as usize);
                }
                expected_fail = true;
            }
            RangeDamage::Unrelated => {
                // Corrupt an off-path inline tree node, an unread chunk, or padding: must SUCCEED!
                let off_path: Vec<_> = nodes
                    .iter()
                    .filter(|(_, r)| r.end <= start_chunk || r.start > end_chunk)
                    .collect();
                let pad_pos = body_end(MIN_PADDED_RECIPIENTS, size);
                if !off_path.is_empty() {
                    let (node_range, _) = off_path[usize::from(node_choice) % off_path.len()];
                    flip = Some(node_range.start);
                } else if start_chunk > 0 {
                    flip = Some(chunk_ranges[0].start);
                } else if pad > 0 {
                    flip = Some(pad_pos);
                }
            }
        }
    }

    let (_, reader) = decrypt_reader(receivers, senders, Patched::new(frame, base, flip)).unwrap();
    check_reader_range(reader, body, start, length, stop, expected_fail);
}

fn check_reader_range(
    mut reader: impl Read + Seek,
    body: &[u8],
    start: u64,
    length: Option<u64>,
    stop: usize,
    expected_fail: bool,
) {
    // A seek beyond EOF fails, but an oversized take simply stops at EOF.
    let seek = reader.seek(SeekFrom::Start(start));
    if start > body.len() as u64 {
        assert_eq!(seek.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(reader.stream_position().unwrap(), 0);
        return;
    }
    assert_eq!(seek.unwrap(), start);
    let mut out = Vec::new();
    let result = reader
        .by_ref()
        .take(length.unwrap_or(u64::MAX))
        .read_to_end(&mut out);
    assert_eq!(reader.stream_position().unwrap(), stop as u64);
    if expected_fail {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        if stop > start as usize {
            // Revisit an authenticated leaf after the failed load.
            reader.seek(SeekFrom::Start(start)).unwrap();
            let mut byte = [0];
            reader.read_exact(&mut byte).unwrap();
            assert_eq!(byte[0], body[start as usize]);
        }
    } else {
        assert_eq!(result.unwrap(), stop - start as usize);
    }
    assert!(out == body[start as usize..stop]);
}

fn range_bound(size: usize, unit: usize) -> impl Strategy<Value = u64> {
    let edges = vec![
        0u64,
        1,
        unit.saturating_sub(1) as u64,
        unit as u64,
        size.saturating_sub(1) as u64,
        size as u64,
        size as u64 + 1,
        u64::MAX,
    ];
    prop_oneof![
        7 => prop::sample::select(edges),
        1 => 0u64..=(size as u64 + 1),
    ]
}

#[test]
fn encrypted_and_signed_ranges_boundaries() {
    use RangeDamage::*;
    for (case, &len) in RANGE_SIG_LENGTHS.iter().enumerate() {
        let size = len as u64;
        for damage in [Clean, TargetData, TargetMetadata, Unrelated] {
            check_signed_range(case, 0, None, damage, false, 0);
            check_signed_range(case, size, Some(0), damage, true, 0);
            if size >= CHUNK as u64 {
                check_signed_range(case, CHUNK as u64 - 1, Some(2), damage, true, 1);
            }
        }
        check_signed_range(case, 1, Some(u64::MAX), Clean, false, 0);
        check_signed_range(case, size + 1, Some(0), Clean, false, 0);
        let leaves = len.div_ceil(CHUNK);
        if leaves > 2 {
            // The last internal node can fail after an intact prefix.
            check_signed_range(case, 0, None, TargetMetadata, true, (leaves - 2) as u8);
        }
    }
    for (case, &len) in RANGE_ENC_SPECS.iter().enumerate() {
        let size = len as u64;
        for damage in [Clean, TargetData, TargetMetadata, Unrelated] {
            check_encrypted_range(case, 0, None, damage, false, 0);
            check_encrypted_range(case, size, Some(0), damage, true, 0);
            if size >= CHUNK as u64 {
                check_encrypted_range(case, CHUNK as u64 - 1, Some(2), damage, true, 1);
            }
        }
        check_encrypted_range(case, 1, Some(u64::MAX), Clean, false, 0);
        check_encrypted_range(case, size + 1, Some(0), Clean, false, 0);
    }
}

#[test]
fn signed_ranges_match_the_requested_slice() {
    let _ = range_fixtures();
    let inputs = (0..RANGE_SIG_LENGTHS.len()).prop_flat_map(|case| {
        let size = RANGE_SIG_LENGTHS[case];
        let start = range_bound(size, CHUNK);
        let len = prop_oneof![Just(None), range_bound(size, CHUNK).prop_map(Some)];
        (
            Just(case),
            start,
            len,
            range_damage_strategy(),
            any::<bool>(),
            any::<u8>(),
        )
    });
    proptest!(
        proptest_config(64, file!()),
        |((case, start, len, damage, base_offset, node_choice) in inputs)| {
            check_signed_range(case, start, len, damage, base_offset, node_choice);
        }
    );
}

#[test]
fn encrypted_ranges_match_the_requested_slice() {
    let _ = range_fixtures();
    let inputs = (0..RANGE_ENC_SPECS.len()).prop_flat_map(|case| {
        let size = RANGE_ENC_SPECS[case];
        let start = range_bound(size, CHUNK);
        let len = prop_oneof![Just(None), range_bound(size, CHUNK).prop_map(Some)];
        (
            Just(case),
            start,
            len,
            range_damage_strategy(),
            any::<bool>(),
            any::<u8>(),
        )
    });
    proptest!(
        proptest_config(64, file!()),
        |((case, start, len, damage, base_offset, node_choice) in inputs)| {
            check_encrypted_range(case, start, len, damage, base_offset, node_choice);
        }
    );
}
