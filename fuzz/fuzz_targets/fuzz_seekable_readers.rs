#![no_main]

use std::{
    assert_matches,
    io::{self, BufRead, Cursor as IoCursor, Read, Seek, SeekFrom},
    sync::LazyLock,
};

use actual_trash_fuzz::{
    Cursor,
    fail_read_after::FailReadAfter,
    fixtures::{indexed, keys, payload, pools},
    layout::{
        CHUNK, CHUNK_HEADER, MIN_PADDED_RECIPIENTS, NODE, OUTBOARD, body_end, ciphertext_chunks,
        inline_node_ranges, node_leaf_range, padding_len,
    },
    messages::Damaged,
};
use actual_trash_messages::{Error, VerifiedReader, decrypt_reader, encrypt, verify_range};
use libfuzzer_sys::fuzz_target;

// Tree shapes covering 0, 1, 2, 3, and 5 leaves (empty, single, power-of-two, asymmetric).
const LENGTHS: [usize; 5] = [0, 17, CHUNK + 17, 2 * CHUNK + 17, 4 * CHUNK + 17];

struct Fixture {
    body: Vec<u8>,
    frame: Vec<u8>,
    sig: Vec<u8>,
    chunk_ranges: Vec<std::ops::Range<usize>>,
    inline_nodes: Vec<(std::ops::Range<usize>, std::ops::Range<usize>)>,
}

fn fixtures() -> &'static [Fixture; 5] {
    static BUILT: LazyLock<[Fixture; 5]> = LazyLock::new(|| {
        let (sk, _, _, recipients) = keys();
        let raw = payload(41, *LENGTHS.last().unwrap());
        LENGTHS.map(|len| {
            let body = raw[..len].to_vec();
            let mut frame = Vec::new();
            encrypt(sk, recipients, body.as_slice(), &mut frame).unwrap();
            let sig = indexed(sk, &body);
            let chunk_ranges = ciphertext_chunks(MIN_PADDED_RECIPIENTS, len).collect();
            let inline_nodes = inline_node_ranges(MIN_PADDED_RECIPIENTS, len);
            Fixture {
                body,
                frame,
                sig,
                chunk_ranges,
                inline_nodes,
            }
        })
    });
    &BUILT
}

fn pick_offset(input: &mut Cursor<'_>, len: usize) -> u64 {
    let edges = [
        0u64,
        1,
        (CHUNK - 1) as u64,
        CHUNK as u64,
        (CHUNK + 1) as u64,
        len.saturating_sub(1) as u64,
        len as u64,
        (len as u64).saturating_add(1),
        u64::MAX,
    ];
    match input.u8() % 4 {
        0 | 1 => edges[usize::from(input.u8()) % edges.len()],
        2 => u64::from(input.u32()) % (len as u64 + 64),
        _ => input.u64(),
    }
}

fn pick_signed_delta(input: &mut Cursor<'_>, len: usize) -> i64 {
    let len_i = len as i64;
    let c = CHUNK as i64;
    let edges = [
        i64::MIN,
        -len_i - 1,
        -len_i,
        -c - 1,
        -c,
        -1,
        0,
        1,
        c,
        len_i,
        len_i + 1,
        i64::MAX,
    ];
    match input.u8() % 3 {
        0 => edges[usize::from(input.u8()) % edges.len()],
        1 => i64::from(input.u32() as i32),
        _ => input.i64(),
    }
}

fn prefixed_bytes(base: usize, data: &[u8]) -> Vec<u8> {
    let mut buf = vec![0xaa; base + data.len()];
    buf[base..].copy_from_slice(data);
    buf
}

fn drive_reader(
    body: &[u8],
    mut reader: impl BufRead + Seek,
    input: &mut Cursor<'_>,
    arm_fault: impl Fn(usize, usize, usize),
    disarm_fault: impl Fn(),
) {
    let len = body.len();
    let num_chunks = len.div_ceil(CHUNK);
    let mut plain = IoCursor::new(body);
    let op_count = 1 + usize::from(input.u8() % 16);

    for _ in 0..op_count {
        if input.remaining_len() == 0 {
            break;
        }
        let op = input.u8() % 6;
        let remaining_in_chunk = CHUNK - (plain.position() as usize % CHUNK);
        match op {
            0..=2 => {
                let from = match op {
                    0 => SeekFrom::Start(pick_offset(input, len)),
                    1 => SeekFrom::End(pick_signed_delta(input, len)),
                    _ => SeekFrom::Current(pick_signed_delta(input, len)),
                };
                let prev = plain.position();
                match plain.seek(from) {
                    Ok(pos) if pos <= len as u64 => {
                        assert_eq!(reader.seek(from).unwrap(), pos);
                    }
                    _ => {
                        plain.set_position(prev);
                        assert_eq!(
                            reader.seek(from).unwrap_err().kind(),
                            io::ErrorKind::InvalidInput
                        );
                    }
                }
            }
            3 => {
                let size = usize::from(input.u16());
                let mut got_buf = vec![0u8; size];
                let got = reader.read(&mut got_buf).unwrap();
                let avail = (len - plain.position() as usize).min(remaining_in_chunk);
                let want = size.min(avail);
                assert_eq!(got, want);
                let mut expected = vec![0u8; want];
                plain.read_exact(&mut expected).unwrap();
                assert_eq!(&got_buf[..got], &expected[..]);
            }
            4 => {
                let expected = {
                    let buf = plain.fill_buf().unwrap();
                    &buf[..buf.len().min(remaining_in_chunk)]
                };
                let got = reader.fill_buf().unwrap();
                assert_eq!(got, expected);
                let amt = if expected.is_empty() {
                    0
                } else {
                    usize::from(input.u16()) % (expected.len() + 1)
                };
                plain.consume(amt);
                reader.consume(amt);
            }
            _ => {
                if num_chunks < 2 {
                    continue;
                }
                if plain.position() == len as u64 {
                    plain.rewind().unwrap();
                    reader.rewind().unwrap();
                }
                let cached = plain.position() as usize / CHUNK;
                // Ensure current chunk is cached before jumping to a distinct chunk.
                reader.fill_buf().unwrap();
                let step = 1 + usize::from(input.u8()) % (num_chunks - 1);
                let next_chunk = (cached + step) % num_chunks;
                let start = next_chunk * CHUNK;
                let chunk_len = (len - start).min(CHUNK);
                let fault_pos = input.u32() as usize;
                let revisit = input.bool();

                reader.seek(SeekFrom::Start(start as u64)).unwrap();
                arm_fault(chunk_len, fault_pos, next_chunk);
                let mut byte = [0x55];
                assert_eq!(
                    reader.read(&mut byte).unwrap_err().kind(),
                    io::ErrorKind::Other
                );
                disarm_fault();
                assert_eq!(byte, [0x55]);
                assert_eq!(reader.stream_position().unwrap(), start as u64);

                let resume = if revisit {
                    let old = (cached * CHUNK) as u64;
                    reader.seek(SeekFrom::Start(old)).unwrap();
                    old
                } else {
                    start as u64
                };
                plain.set_position(resume);
                let expected_len = (len - resume as usize).min(CHUNK);
                assert_eq!(
                    reader.fill_buf().unwrap(),
                    &body[resume as usize..resume as usize + expected_len]
                );
            }
        }
        assert_eq!(reader.stream_position().unwrap(), plain.position());
    }
}

fn check_range_and_damage(fixture: &Fixture, input: &mut Cursor<'_>) {
    let (_, receivers, senders, _) = keys();
    let size = fixture.body.len();
    let start = pick_offset(input, size);
    let len_opt = match input.u8() % 3 {
        0 => None,
        1 => Some(0),
        _ => Some(pick_offset(input, size)),
    };
    let damage_mode = input.u8() % 4;
    let node_choice = input.u8();
    let base = usize::from(input.u8() % 24);
    let sig_base = usize::from(input.u8() % 24);
    let test_encrypted = input.bool();

    let end = len_opt.map_or(size as u64, |n| start.saturating_add(n));
    let valid = start <= end && end <= size as u64;
    let nonempty = valid && start < end;

    if test_encrypted {
        let mut flip = None;
        let mut expected_fail = false;
        let mut stop = end.min(size as u64) as usize;
        if nonempty {
            let start_chunk = start as usize / CHUNK;
            let end_chunk = (stop - 1) / CHUNK;
            match damage_mode {
                0 => {}
                1 => {
                    flip = Some(fixture.chunk_ranges[end_chunk].end - 1);
                    stop = (end_chunk * CHUNK).max(start as usize);
                    expected_fail = true;
                }
                2 => {
                    let on_path: Vec<_> = fixture
                        .inline_nodes
                        .iter()
                        .filter(|(_, r)| r.start <= end_chunk && r.end > start_chunk)
                        .collect();
                    if !on_path.is_empty() && !node_choice.is_multiple_of(2) {
                        let (nr, lr) = on_path[usize::from(node_choice / 2) % on_path.len()];
                        let first_affected = lr.start.max(start_chunk);
                        stop = (first_affected * CHUNK).max(start as usize);
                        flip = Some(nr.start + usize::from(node_choice) % NODE);
                    } else {
                        flip = Some(fixture.chunk_ranges[end_chunk].start - CHUNK_HEADER);
                        stop = (end_chunk * CHUNK).max(start as usize);
                    }
                    expected_fail = true;
                }
                _ => {
                    let off_path: Vec<_> = fixture
                        .inline_nodes
                        .iter()
                        .filter(|(_, r)| r.end <= start_chunk || r.start > end_chunk)
                        .collect();
                    let pad = padding_len(MIN_PADDED_RECIPIENTS, size);
                    if !off_path.is_empty() {
                        let (nr, _) = off_path[usize::from(node_choice) % off_path.len()];
                        flip = Some(nr.start);
                    } else if start_chunk > 0 {
                        flip = Some(fixture.chunk_ranges[0].start);
                    } else if pad > 0 {
                        flip = Some(body_end(MIN_PADDED_RECIPIENTS, size));
                    }
                }
            }
        }
        let (_, mut reader) = decrypt_reader(
            receivers,
            senders,
            Damaged::prefixed(&fixture.frame, base, flip.as_slice()),
        )
        .unwrap();
        let seek = reader.seek(SeekFrom::Start(start));
        if start > size as u64 {
            assert_eq!(seek.unwrap_err().kind(), io::ErrorKind::InvalidInput);
            return;
        }
        assert_eq!(seek.unwrap(), start);
        let mut out = Vec::new();
        let res = reader
            .by_ref()
            .take(len_opt.unwrap_or(u64::MAX))
            .read_to_end(&mut out);
        assert_eq!(reader.stream_position().unwrap(), stop as u64);
        if expected_fail {
            assert_eq!(res.unwrap_err().kind(), io::ErrorKind::InvalidData);
        } else {
            assert_eq!(res.unwrap(), stop - start as usize);
        }
        assert_eq!(out, fixture.body[start as usize..stop]);
    } else {
        let mut file_flip = None;
        let mut sig_flip = None;
        let mut expected_fail = false;
        let mut stop = end.min(size as u64) as usize;
        if nonempty {
            let start_leaf = start as usize / CHUNK;
            let end_leaf = (stop - 1) / CHUNK;
            let leaves = size.div_ceil(CHUNK);
            let nodes = leaves.saturating_sub(1);
            match damage_mode {
                0 => {}
                1 => {
                    let leaf_end = ((end_leaf + 1) * CHUNK).min(size);
                    file_flip = Some(leaf_end - 1);
                    stop = (end_leaf * CHUNK).max(start as usize);
                    expected_fail = true;
                }
                2 if nodes > 0 => {
                    let on_path: Vec<usize> = (0..nodes)
                        .filter(|&n| {
                            let r = node_leaf_range(leaves, n);
                            r.start <= end_leaf && r.end > start_leaf
                        })
                        .collect();
                    let node = on_path[usize::from(node_choice) % on_path.len()];
                    let r = node_leaf_range(leaves, node);
                    let first_affected = r.start.max(start_leaf);
                    stop = (first_affected * CHUNK).max(start as usize);
                    sig_flip = Some(OUTBOARD + node * NODE + usize::from(node_choice) % NODE);
                    expected_fail = true;
                }
                3 => {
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
                _ => {}
            }
        }
        let file = Damaged::prefixed(&fixture.body, base, file_flip.as_slice());
        let index = Damaged::prefixed(&fixture.sig, sig_base, sig_flip.as_slice());
        let mut out = Vec::new();
        let res = verify_range(senders, file, index, start, len_opt, &mut out);
        if !valid {
            assert_matches!(res, Err(Error::InvalidLength));
            assert!(out.is_empty());
        } else if expected_fail {
            assert_matches!(res, Err(Error::InvalidSignature));
            assert_eq!(out, fixture.body[start as usize..stop]);
        } else {
            let verified = res.unwrap();
            assert_eq!(verified.file_len, size as u64);
            assert_eq!(out, fixture.body[start as usize..stop]);
        }
    }
}

fuzz_target!(
    init: {
        let _ = fixtures();
    },
    |data: &[u8]| {
        let mut input = Cursor::new(data);
        let case = usize::from(input.u8()) % LENGTHS.len();
        let mode = input.u8();
        if mode == 255 {
            let f = &fixtures()[case];
            actual_trash_fuzz::messages::check_start_positions(&f.body, &f.frame, &f.sig, input.u64());
            return;
        }
        let mode = mode % 3;
        let base = usize::from(input.u8() % 24);
        let sig_base = usize::from(input.u8() % 24);
        let fixture = &fixtures()[case];
        let (_, receivers, senders, _) = keys();

        pools().0.install(|| match mode {
            0 => {
                let buf = prefixed_bytes(base, &fixture.frame);
                let (mut source, arm) = FailReadAfter::controlled(&buf);
                source.seek(SeekFrom::Start(base as u64)).unwrap();
                let (_, reader) = decrypt_reader(receivers, senders, source).unwrap();
                drive_reader(
                    &fixture.body,
                    reader,
                    &mut input,
                    |chunk_len, pos, _| arm(pos % (CHUNK_HEADER + chunk_len)),
                    || arm(usize::MAX),
                );
            }
            1 => {
                let file_buf = prefixed_bytes(base, &fixture.body);
                let sig_buf = prefixed_bytes(sig_base, &fixture.sig);
                let (mut file, arm_file) = FailReadAfter::controlled(&file_buf);
                let (mut sig, arm_sig) = FailReadAfter::controlled(&sig_buf);
                file.seek(SeekFrom::Start(base as u64)).unwrap();
                sig.seek(SeekFrom::Start(sig_base as u64)).unwrap();
                let (_, reader) = VerifiedReader::open(senders, file, sig).unwrap();
                drive_reader(
                    &fixture.body,
                    reader,
                    &mut input,
                    |chunk_len, pos, _| {
                        arm_file(pos % chunk_len);
                    },
                    || {
                        arm_file(usize::MAX);
                        arm_sig(usize::MAX);
                    },
                );
            }
            _ => check_range_and_damage(fixture, &mut input),
        });
    }
);
