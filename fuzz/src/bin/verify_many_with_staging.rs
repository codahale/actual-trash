#![forbid(unsafe_code)]

use actual_trash::{Error, SecretKey, verify_many_with_staging};
use actual_trash_fuzz::{Scheduled, run};

fn schedule(code: u8) -> [usize; 3] {
    [(code & 15) as usize, (code >> 4) as usize, 17]
}

fn target() -> impl Fn(&[u8]) {
    let body: Vec<_> = (0..=255u8).collect();
    let fixtures = [1, 2, 3].map(|id| {
        let key = SecretKey::from_seed(&[id; 32]).unwrap();
        (key.public_key(), key.sign(&body[..]).unwrap())
    });

    move |input| {
        // The first three bytes control threshold and I/O. Each remaining byte
        // appends a signer (0..=2) or a signature (3..=5) to its ordered list.
        let [threshold, read, write, ops @ ..] = input else {
            return;
        };
        let threshold = (threshold & 7) as usize;
        let mut signers = Vec::new();
        let mut signer_ids = Vec::new();
        let mut signatures = Vec::new();
        let mut signature_ids = Vec::new();
        for &op in ops.iter().take(16) {
            match (op % 6) as usize {
                i @ 0..=2 => {
                    signers.push(fixtures[i].0.clone());
                    signer_ids.push(i);
                }
                i => {
                    signatures.push(&fixtures[i - 3].1);
                    signature_ids.push(i - 3);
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
        if signers.is_empty() {
            assert!(matches!(result, Err(Error::InvalidKey)));
            return;
        }

        let mut expected = Vec::new();
        for id in signature_ids {
            if let Some(i) = signer_ids.iter().position(|&candidate| candidate == id)
                && !expected.contains(&i)
            {
                expected.push(i);
            }
        }
        if threshold == 0 || threshold > expected.len() {
            assert!(matches!(result, Err(Error::InvalidSignature)));
        } else {
            let matched = result.unwrap();
            assert_eq!(matched.len(), expected.len());
            for (actual, i) in matched.into_iter().zip(expected) {
                assert!(std::ptr::eq(actual, &signers[i]));
            }
            assert_eq!(staged, body);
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
