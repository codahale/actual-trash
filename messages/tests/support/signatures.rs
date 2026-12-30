#![allow(dead_code)]

use std::{
    io::{self, Cursor, Read},
    sync::LazyLock,
};

use actual_trash_messages::{
    Error, Identity, Verification, VerifiedReader, verify, verify_range, verify_reader,
    verify_stream,
};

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
    check_sig_mutation_with(case, mutation, at, 1, 1);
}

pub fn check_sig_mutation_with(
    case: usize,
    mutation: SigMutation,
    at: usize,
    mask: u8,
    append_len: usize,
) {
    let mask = mask.max(1);
    let append_len = append_len.max(1);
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
                sig_buf.resize(sig_buf.len() + append_len, mask);
            } else {
                sig_buf[at] ^= mask;
            }
            (base_file, sig_buf.as_slice())
        }
        SigMutation::FileFlip => {
            if len == 0 {
                file_buf = vec![mask; append_len];
            } else {
                file_buf = base_file.to_vec();
                file_buf[at % len] ^= mask;
            }
            (file_buf.as_slice(), base_sig.as_slice())
        }
        SigMutation::FileTruncate => (&base_file[..at.min(len)], base_sig.as_slice()),
        SigMutation::FileAppend => {
            file_buf = Vec::with_capacity(len + append_len);
            file_buf.extend_from_slice(base_file);
            file_buf.resize(len + append_len, mask);
            (file_buf.as_slice(), base_sig.as_slice())
        }
    };

    let intact = matches!(mutation, SigMutation::Intact)
        || (matches!(mutation, SigMutation::SigTruncate) && at >= size)
        || (matches!(mutation, SigMutation::FileTruncate) && at >= len);

    let check_metadata = |verified: Verification<'_, Identity>| {
        assert!(std::ptr::eq(verified.signer, &senders[0]));
        assert_eq!(&verified.verifying_key, sender_vk);
        assert_eq!(verified.file_len, len as u64);
    };
    let check_result = |result: Result<_, Error>| {
        if intact {
            check_metadata(result.unwrap());
        } else {
            std::assert_matches!(result, Err(Error::InvalidSignature));
        }
    };

    let mut out = Vec::new();
    check_result(verify_reader(senders, file, sig, &mut out));
    check_result(verify(senders, file, sig));
    if intact {
        assert!(out == base_file);
    } else {
        assert!(file.starts_with(&out));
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
    check_result(verify_stream(senders, file, sig, &mut out));
    assert!(
        out == base_file[..stream_prefix],
        "stream mismatch for case={case} mutation={mutation:?} at={at}"
    );

    out.clear();
    check_result(verify_range(
        senders,
        Cursor::new(file),
        Cursor::new(sig),
        0,
        None,
        &mut out,
    ));
    assert!(
        out == base_file[..range_prefix],
        "range mismatch for case={case} mutation={mutation:?} at={at}"
    );

    out.clear();
    // Opening checks the signed header and both lengths. The reader checks
    // outboard nodes and file data only when it reaches the affected leaf.
    let opened = VerifiedReader::open(senders, Cursor::new(file), Cursor::new(sig));
    if file.len() != len || sig.len() != size || sig[..OUTBOARD] != base_sig[..OUTBOARD] {
        assert!(matches!(opened, Err(Error::InvalidSignature)));
    } else {
        let (metadata, mut reader) = opened.unwrap();
        check_metadata(metadata);
        let result = reader.read_to_end(&mut out);
        if intact {
            assert_eq!(result.unwrap(), len);
        } else {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }
    assert!(out == base_file[..range_prefix]);
}

/// Exercise a device-like signer through the public APIs, including failure at EOF.
pub fn check_signer(operation: u8, fault: u8, body: &[u8]) {
    use super::fixtures::{receiver_pairs, recipient_pairs};
    use actual_trash_messages::{
        SignError, Signer, VerifyingKey87, authenticate, encrypt, sign, sign_indexed,
    };
    use std::cell::Cell;

    struct Device {
        encrypted: bool,
        fault: u8,
        called: Cell<bool>,
        queried: Cell<bool>,
    }

    impl Signer for Device {
        fn verifying_key(&self) -> &VerifyingKey87 {
            // Change the advertised key on any second query or after signing.
            let changed = self.queried.replace(true) || self.called.get();
            &test_keys().verifying[usize::from(changed)]
        }

        fn try_sign(
            &self,
            message: &[u8],
            context: &[u8],
        ) -> Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>, SignError> {
            assert!(!self.called.replace(true));
            if self.encrypted {
                assert_eq!(context, b"actual-trash-v1 sig:message");
                assert_eq!(message.len(), 330);
            } else {
                assert_eq!(context, b"actual-trash-v1 sig:detached");
                assert_eq!(message.len(), 104);
            }
            let keys = &test_keys().signing;
            match self.fault {
                0 => keys[0].try_sign(message, context),
                1 => Err(SignError::Signing("cancelled")),
                2 => keys[1].try_sign(message, context),
                3 => keys[0].try_sign(message, b""),
                _ => Ok(Box::new([0; VerifyingKey87::SIGNATURE_SIZE])),
            }
        }
    }

    let device = Device {
        encrypted: operation == 2,
        fault,
        called: Cell::new(false),
        queried: Cell::new(false),
    };
    let mut out = Vec::new();
    let result = match operation {
        0 => sign(&device, body).map(|sig| out.extend_from_slice(&*sig)),
        1 => sign_indexed(&device, body, Cursor::new(Vec::new()), &mut out),
        _ => encrypt(&device, &recipient_pairs()[1..2], body, &mut out),
    };
    assert!(device.called.get());
    assert!(device.queried.get());
    let ids = [test_keys().identities[0]];
    if fault == 0 {
        result.unwrap();
        let len = if device.encrypted {
            authenticate(&receiver_pairs()[1..2], &ids, out.as_slice())
                .unwrap()
                .payload_len
        } else {
            verify(&ids, body, &out).unwrap().file_len
        };
        assert_eq!(len, body.len() as u64);
    } else {
        assert!(matches!(result, Err(Error::Signing(_))));
        if device.encrypted {
            assert_eq!(
                out.len(),
                message_len(MIN_PADDED_RECIPIENTS, body.len()) - TRAILER
            );
        } else {
            assert!(out.is_empty());
        }
    }
}
