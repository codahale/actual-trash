#![forbid(unsafe_code)]

use std::io::Cursor;

use actual_trash::{Error, SecretKey, verify_many_with_staging, verify_readers};
use actual_trash_fuzz::{Scheduled, expected_signers, run};

fn schedule(code: u8) -> [usize; 3] {
    [(code & 15) as usize, (code >> 4) as usize, 17]
}

fn target() -> impl Fn(&[u8]) {
    let body: Vec<_> = (0..=255u8).collect();
    let fixtures = [1, 2, 3].map(|id| {
        let key = SecretKey::from_seed(&[id; 32]).unwrap();
        let mut indexed = Vec::new();
        key.sign_indexed(&body[..], Cursor::new(Vec::new()), &mut indexed)
            .unwrap();
        let mut invalid = indexed.clone();
        invalid.push(0);
        (
            key.public_key(),
            key.sign(&body[..]).unwrap(),
            indexed,
            invalid,
        )
    });

    move |input| {
        // The first three bytes control threshold and I/O. Each remaining byte
        // appends a signer, flat signature, index, or invalid index.
        let [threshold, read, write, ops @ ..] = input else {
            return;
        };
        let threshold = (threshold & 7) as usize;
        let mut signers = Vec::new();
        let mut signer_ids = Vec::new();
        let mut signatures = Vec::new();
        let mut signature_ids = Vec::new();
        for &op in ops.iter().take(16) {
            match (op % 12) as usize {
                i @ 0..=2 => {
                    signers.push(fixtures[i].0.clone());
                    signer_ids.push(i);
                }
                i @ 3..=5 => {
                    signatures.push(fixtures[i - 3].1.as_slice());
                    signature_ids.push(i - 3);
                }
                i @ 6..=8 => {
                    signatures.push(fixtures[i - 6].2.as_slice());
                    signature_ids.push(i - 6);
                }
                i => {
                    signatures.push(fixtures[i - 9].3.as_slice());
                }
            }
        }

        let mut staged = Vec::new();
        let result = verify_many_with_staging(
            &signers,
            Scheduled::new(&body[..], &schedule(*read)),
            &signatures,
            threshold,
            Scheduled::new(&mut staged, &schedule(*write)),
        );
        let signature_steps = schedule(*read);
        let mut readers: Vec<_> = signatures
            .iter()
            .map(|signature| Scheduled::new(*signature, &signature_steps))
            .collect();
        let mut staged_from_readers = Vec::new();
        let reader_result = verify_readers(
            &signers,
            Scheduled::new(&body[..], &schedule(*read)),
            &mut readers,
            threshold,
            &mut staged_from_readers,
        );
        if signers.is_empty() {
            assert!(matches!(result, Err(Error::InvalidKey)));
            assert!(matches!(reader_result, Err(Error::InvalidKey)));
            return;
        }

        let expected = expected_signers(&signer_ids, &signature_ids);
        if threshold == 0 || threshold > expected.len() {
            assert!(matches!(result, Err(Error::InvalidSignature)));
            assert!(matches!(reader_result, Err(Error::InvalidSignature)));
        } else {
            let matched = result.unwrap();
            let read_matched = reader_result.unwrap();
            assert_eq!(matched.len(), expected.len());
            assert_eq!(read_matched.len(), expected.len());
            for ((actual, read_actual), i) in matched.into_iter().zip(read_matched).zip(expected) {
                assert!(std::ptr::eq(actual, &signers[i]));
                assert!(std::ptr::eq(read_actual, &signers[i]));
            }
            assert_eq!(staged, body);
            assert_eq!(staged_from_readers, body);
        }
    }
}

fn main() {
    run(target, &[1, 0, 0, 0, 3]);
}

#[test]
fn replay_corpus() {
    actual_trash_fuzz::replay(env!("CARGO_BIN_NAME"), target());
}
