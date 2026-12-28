#![allow(dead_code)]

use std::{
    io::{self, Cursor, Read},
    sync::LazyLock,
};

use actual_trash::{Error, VerifiedReader, verify, verify_range, verify_reader, verify_stream};

use super::{
    fixtures::{indexed, payload, test_keys},
    layout::*,
};

pub const SIG_LENGTHS: [usize; 19] = [
    0,
    CHUNK - 1,
    CHUNK,
    CHUNK + 1,
    2 * CHUNK - 1,
    2 * CHUNK,
    2 * CHUNK + 1,
    3 * CHUNK - 1,
    3 * CHUNK,
    3 * CHUNK + 1,
    7 * CHUNK - 1,
    7 * CHUNK,
    7 * CHUNK + 1,
    8 * CHUNK - 1,
    8 * CHUNK,
    8 * CHUNK + 1,
    9 * CHUNK - 1,
    9 * CHUNK,
    9 * CHUNK + 1,
];

pub struct SigFixtures {
    pub bytes: Vec<u8>,
    pub sigs: [Vec<u8>; 19],
}

pub fn sig_fixtures() -> &'static SigFixtures {
    static FIXTURES: LazyLock<SigFixtures> = LazyLock::new(|| {
        let keys = test_keys();
        let bytes = payload(23, 9 * CHUNK + 1);
        let sigs = SIG_LENGTHS.map(|len| {
            let sig = indexed(&keys.signing[1], &bytes[..len]);
            assert_eq!(sig.len(), indexed_len(len));
            assert_eq!(&sig[FLAT..INDEX_ROOT], &(len as u64).to_be_bytes());
            sig
        });
        SigFixtures { bytes, sigs }
    });
    &FIXTURES
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SigMutation {
    Intact,
    SigTruncate,
    SigFlip,
    FileFlip,
    FileTruncate,
    FileAppend,
}

pub fn check_sig_mutation(case: usize, mutation: SigMutation, at: usize) {
    let keys = test_keys();
    let senders = &keys.identities[1..3];
    let sender_vk = &keys.verifying[1];
    let fixtures = sig_fixtures();
    let len = SIG_LENGTHS[case];
    let leaves = len.div_ceil(CHUNK);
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

    // Truncating an indexed signature at FLAT leaves leading tag 1, so it is rejected.
    let mut out = Vec::new();
    let reader_res = verify_reader(senders, file, sig, &mut out);
    if intact {
        let verified = reader_res.unwrap();
        assert!(std::ptr::eq(verified.signer, &senders[0]));
        assert_eq!(&verified.verifying_key, sender_vk);
        assert_eq!(verified.file_len, len as u64);
        assert!(out == base_file);
        let whole = verify(senders, file, sig).unwrap();
        assert!(std::ptr::eq(whole.signer, &senders[0]));
        assert_eq!(&whole.verifying_key, sender_vk);
        assert_eq!(whole.file_len, len as u64);
    } else {
        assert!(matches!(reader_res, Err(Error::InvalidSignature)));
        assert!(file.starts_with(&out));
        assert!(matches!(
            verify(senders, file, sig),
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
                    node_leaf_range(leaves, (at - OUTBOARD) / NODE).start * CHUNK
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
                    let bad_leaf = (at % len) / CHUNK;
                    let p = bad_leaf * CHUNK;
                    (p, p)
                }
            }
            SigMutation::FileTruncate => {
                let p = (at / CHUNK) * CHUNK;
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
    let stream_res = verify_stream(senders, file, sig, &mut out);
    if intact {
        let verified = stream_res.unwrap();
        assert!(std::ptr::eq(verified.signer, &senders[0]));
        assert_eq!(&verified.verifying_key, sender_vk);
        assert_eq!(verified.file_len, len as u64);
    } else {
        assert!(matches!(stream_res, Err(Error::InvalidSignature)));
    }
    assert!(
        out == base_file[..stream_prefix],
        "stream mismatch for case={case} mutation={mutation:?} at={at}"
    );

    out.clear();
    let range_res = verify_range(
        senders,
        Cursor::new(file),
        Cursor::new(sig),
        0,
        None,
        &mut out,
    );
    if intact {
        let verified = range_res.unwrap();
        assert!(std::ptr::eq(verified.signer, &senders[0]));
        assert_eq!(&verified.verifying_key, sender_vk);
        assert_eq!(verified.file_len, len as u64);
    } else {
        assert!(matches!(range_res, Err(Error::InvalidSignature)));
    }
    assert!(
        out == base_file[..range_prefix],
        "range mismatch for case={case} mutation={mutation:?} at={at}"
    );

    out.clear();
    match VerifiedReader::open(senders, Cursor::new(file), Cursor::new(sig)) {
        Ok((metadata, mut reader)) => {
            assert!(std::ptr::eq(metadata.signer, &senders[0]));
            assert_eq!(&metadata.verifying_key, sender_vk);
            assert_eq!(metadata.file_len, len as u64);
            let result = reader.read_to_end(&mut out);
            if intact {
                assert_eq!(result.unwrap(), len);
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
        }
        Err(Error::InvalidSignature) => assert!(!intact),
        Err(e) => panic!("unexpected open failure: {e}"),
    }
    assert!(out == base_file[..range_prefix]);
}
