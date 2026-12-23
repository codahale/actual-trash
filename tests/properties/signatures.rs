use super::*;
use actual_trash::{verify_range, verify_reader, verify_stream};

// Identify the first leaf that needs a given preorder node.
fn first_leaf(mut leaves: usize, mut node: usize) -> usize {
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
    first
}

const SIG_LENGTHS: [usize; 19] = [
    0,
    SEGMENT - 1,
    SEGMENT,
    SEGMENT + 1,
    2 * SEGMENT - 1,
    2 * SEGMENT,
    2 * SEGMENT + 1,
    3 * SEGMENT - 1,
    3 * SEGMENT,
    3 * SEGMENT + 1,
    7 * SEGMENT - 1,
    7 * SEGMENT,
    7 * SEGMENT + 1,
    8 * SEGMENT - 1,
    8 * SEGMENT,
    8 * SEGMENT + 1,
    9 * SEGMENT - 1,
    9 * SEGMENT,
    9 * SEGMENT + 1,
];

struct SigFixtures {
    bytes: Vec<u8>,
    sigs: [Vec<u8>; 19],
}

fn sig_fixtures() -> &'static SigFixtures {
    static FIXTURES: LazyLock<SigFixtures> = LazyLock::new(|| {
        let (ring_sec, _) = key_ring();
        let bytes = payload(23, 9 * SEGMENT + 1);
        let sigs = SIG_LENGTHS.map(|len| {
            let sig = indexed(&ring_sec[1], &bytes[..len]);
            assert_eq!(sig.len(), indexed_len(len));
            assert_eq!(&sig[FLAT..INDEX_ROOT], &(len as u64).to_be_bytes());
            sig
        });
        SigFixtures { bytes, sigs }
    });
    &FIXTURES
}

#[derive(Clone, Copy, Debug, PartialEq, bolero::TypeGenerator)]
enum SigMutation {
    Intact,
    SigTruncate,
    SigFlip,
    FileFlip,
    FileTruncate,
    FileAppend,
}

fn check_sig_mutation(case: usize, mutation: SigMutation, at: usize) {
    let (_, ring_pub) = key_ring();
    let public = &ring_pub[1..3];
    let fixtures = sig_fixtures();
    let len = SIG_LENGTHS[case];
    let leaves = len.div_ceil(SEGMENT);
    let size = indexed_len(len);
    let base_file = &fixtures.bytes[..len];
    let base_sig = &fixtures.sigs[case];

    let mut file_buf;
    let mut sig_buf;
    let (file, sig): (&[u8], &[u8]) = match mutation {
        SigMutation::Intact => (base_file, base_sig.as_slice()),
        SigMutation::SigTruncate => (base_file, &base_sig[..at.min(size)]),
        SigMutation::SigFlip => {
            sig_buf = base_sig.clone();
            if at >= size {
                sig_buf.push(1);
            } else {
                sig_buf[at] ^= 1;
            }
            (base_file, sig_buf.as_slice())
        }
        SigMutation::FileFlip => {
            if len == 0 {
                file_buf = vec![1];
            } else {
                file_buf = base_file.to_vec();
                file_buf[at % len] ^= 1;
            }
            (file_buf.as_slice(), base_sig.as_slice())
        }
        SigMutation::FileTruncate => (&base_file[..at.min(len)], base_sig.as_slice()),
        SigMutation::FileAppend => {
            file_buf = Vec::with_capacity(len + 1);
            file_buf.extend_from_slice(base_file);
            file_buf.push(1);
            (file_buf.as_slice(), base_sig.as_slice())
        }
    };

    let intact = matches!(mutation, SigMutation::Intact)
        || (matches!(mutation, SigMutation::SigTruncate) && at >= size)
        || (matches!(mutation, SigMutation::FileTruncate) && at >= len);
    let flat = matches!(mutation, SigMutation::SigTruncate) && at == FLAT;

    let mut out = Vec::new();
    let reader_res = verify_reader(public, file, sig, &mut out);
    if intact || flat {
        assert!(std::ptr::eq(reader_res.unwrap(), &public[0]));
        assert!(out == base_file);
        assert!(std::ptr::eq(verify(public, file, sig).unwrap(), &public[0]));
    } else {
        assert!(matches!(reader_res, Err(Error::InvalidSignature)));
        assert!(file.starts_with(&out));
        assert!(matches!(
            verify(public, file, sig),
            Err(Error::InvalidSignature)
        ));
    }

    // Only intact indexed signatures + files pass verify_stream and verify_range.
    let (stream_prefix, range_prefix) = if intact {
        (len, len)
    } else {
        match mutation {
            SigMutation::Intact => (len, len),
            SigMutation::SigTruncate | SigMutation::SigFlip => {
                let p = if at >= size {
                    len
                } else if at >= OUTBOARD {
                    first_leaf(leaves, (at - OUTBOARD) / NODE) * SEGMENT
                } else {
                    0
                };
                // Seekable indexes have their exact size checked before output.
                let rp = if sig.len() != size { 0 } else { p };
                (p, rp)
            }
            SigMutation::FileFlip => {
                if len == 0 {
                    // Empty file became 1-byte file: stream verifies 0 leaves then detects extra byte;
                    // range rejects immediately on file.len() != index.length.
                    (0, 0)
                } else {
                    let bad_leaf = (at % len) / SEGMENT;
                    let p = bad_leaf * SEGMENT;
                    (p, p)
                }
            }
            SigMutation::FileTruncate => {
                let p = (at / SEGMENT) * SEGMENT;
                // Seekable range checks exact file length before reading leaves.
                (p, 0)
            }
            SigMutation::FileAppend => {
                // Streaming releases all verified leaves, then fails on trailing file byte;
                // seekable range rejects immediately on file length mismatch.
                (len, 0)
            }
        }
    };

    out.clear();
    let stream_res = verify_stream(public, file, sig, &mut out);
    if intact {
        assert!(std::ptr::eq(stream_res.unwrap(), &public[0]));
    } else {
        assert!(matches!(stream_res, Err(Error::InvalidSignature)));
    }
    assert!(
        out == base_file[..stream_prefix],
        "stream mismatch for case={case} mutation={mutation:?} at={at}"
    );

    out.clear();
    let range_res = verify_range(
        public,
        Cursor::new(file),
        Cursor::new(sig),
        0,
        None,
        &mut out,
    );
    if intact {
        assert!(std::ptr::eq(range_res.unwrap(), &public[0]));
    } else {
        assert!(matches!(range_res, Err(Error::InvalidSignature)));
    }
    assert!(
        out == base_file[..range_prefix],
        "range mismatch for case={case} mutation={mutation:?} at={at}"
    );
}

fn sig_inputs() -> impl ValueGenerator<Output = (u8, SigMutation, u8, usize)> {
    (
        0u8..SIG_LENGTHS.len() as u8,
        produce::<SigMutation>(),
        0u8..7,
        positions(),
    )
}

#[test]
fn short_inputs_cover_damaged_signatures() {
    let cases = short_cases::<4, _>(sig_inputs());
    use SigMutation::*;
    for m in [
        Intact,
        SigTruncate,
        SigFlip,
        FileFlip,
        FileTruncate,
        FileAppend,
    ] {
        assert!(
            cases.iter().any(|&(_, mode, ..)| mode == m),
            "short inputs missed {m:?}"
        );
    }
    for region in 0u8..7 {
        assert!(
            cases.iter().any(|&(_, _, r, _)| r == region),
            "short inputs missed region {region}"
        );
    }
}

#[test]
fn damaged_signatures_boundaries() {
    for case in 0..SIG_LENGTHS.len() {
        check_sig_mutation(case, SigMutation::Intact, 0);
    }
    let case = 15; // 8 * SEGMENT + 1
    let len = SIG_LENGTHS[case];
    let size = indexed_len(len);
    for at in [
        0,
        PKH,
        PKH + SALT,
        FLAT - 1,
        FLAT,
        INDEX_ROOT,
        OUTBOARD - 1,
        OUTBOARD,
        size - 1,
        size,
    ] {
        check_sig_mutation(case, SigMutation::SigTruncate, at);
        check_sig_mutation(case, SigMutation::SigFlip, at);
    }
    for at in [0, SEGMENT - 1, SEGMENT, 4 * SEGMENT, len - 1] {
        check_sig_mutation(case, SigMutation::FileFlip, at);
        check_sig_mutation(case, SigMutation::FileTruncate, at);
    }
    check_sig_mutation(case, SigMutation::FileAppend, 0);
    check_sig_mutation(0, SigMutation::SigTruncate, FLAT);
    check_sig_mutation(0, SigMutation::SigFlip, OUTBOARD);
    check_sig_mutation(0, SigMutation::FileAppend, 0);
}

#[test]
fn damaged_signatures_release_only_verified_leaves() {
    // Warm up fixtures once before fuzzing starts.
    let _ = sig_fixtures();
    property!(sig_inputs()).for_each(|(case, mutation, region, position)| {
        let case = usize::from(case);
        let len = SIG_LENGTHS[case];
        let size = indexed_len(len);
        let at = match mutation {
            SigMutation::Intact | SigMutation::FileAppend => 0,
            SigMutation::SigTruncate | SigMutation::SigFlip => {
                let fields = [
                    0,
                    PKH,
                    PKH + SALT,
                    FLAT,
                    INDEX_ROOT,
                    OUTBOARD,
                    size,
                    size + 1,
                ];
                let r = usize::from(region);
                let start = fields[r];
                start + index(position, fields[r + 1] - start)
            }
            SigMutation::FileFlip => {
                if len == 0 {
                    0
                } else {
                    index(position, len)
                }
            }
            SigMutation::FileTruncate => index(position, len + 1),
        };
        check_sig_mutation(case, mutation, at);
    });
}
