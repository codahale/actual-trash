#![forbid(unsafe_code)]

use actual_trash::{Error, SIGNATURE_SIZE, SecretKey, verify, verify_many_with_staging};
use actual_trash_fuzz::run;

const VALID: &[u8] = include_bytes!("../../corpus/signature_bytes/valid_empty");

fn target() -> impl Fn(&[u8]) {
    let signer = SecretKey::from_seed(&std::array::from_fn(|i| i as u8))
        .unwrap()
        .public_key();
    let signers = [signer];

    move |input| {
        if input.len() < 2 || input.len() > 64 * 1024 {
            return;
        }
        // A length prefix lets AFL vary signature length and file bytes independently.
        let signature_len = u16::from_le_bytes(input[..2].try_into().unwrap()) as usize;
        let bytes = &input[2..];
        let signature_len = signature_len.min(bytes.len());
        let (signature, file) = bytes.split_at(signature_len);
        let result = verify(&signers, file, signature);
        match &result {
            Ok(key) => {
                assert_eq!(signature, &VALID[2..]);
                assert!(file.is_empty());
                assert!(std::ptr::eq(*key, &signers[0]));
            }
            Err(Error::InvalidSignature) => {
                assert!(signature != &VALID[2..] || !file.is_empty());
            }
            Err(error) => panic!("unexpected signature error: {error}"),
        }
        if let Ok(signature) = <&[u8; SIGNATURE_SIZE]>::try_from(signature) {
            let mut staged = Vec::new();
            let many = verify_many_with_staging(&signers, file, &[signature], 1, &mut staged);
            assert_eq!(many.is_ok(), result.is_ok());
            if many.is_ok() {
                assert_eq!(staged, file);
            }
        }
    }
}

fn main() {
    run(target, VALID);
}

#[test]
fn replay_corpus() {
    actual_trash_fuzz::replay(env!("CARGO_BIN_NAME"), target());
}
