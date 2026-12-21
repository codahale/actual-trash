#![forbid(unsafe_code)]

use actual_trash::{Error, FLAT_SIGNATURE_SIZE, SecretKey, verify, verify_many_with_staging};
use actual_trash_fuzz::run;

const VALID: &[u8] = include_bytes!("../../corpus/signature_bytes/valid_empty");
const INDEXED: &[u8] = include_bytes!("../../corpus/signature_bytes/indexed_empty");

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
        let known_empty = signature == &VALID[2..] || signature == &INDEXED[2..];
        let result = verify(&signers, file, signature);
        match &result {
            Ok(key) => {
                let leaves = file.len().div_ceil(1 << 20);
                let indexed_len = 4731 + 128 * leaves.saturating_sub(1);
                assert!(signature.len() == FLAT_SIGNATURE_SIZE || signature.len() == indexed_len);
                if known_empty {
                    assert!(file.is_empty());
                }
                assert_ne!(
                    input,
                    include_bytes!("../../corpus/signature_bytes/changed_signature")
                );
                assert!(std::ptr::eq(*key, &signers[0]));
            }
            Err(Error::InvalidSignature) => {
                assert!(!known_empty || !file.is_empty());
            }
            Err(error) => panic!("unexpected signature error: {error}"),
        }
        let mut staged = Vec::new();
        let many = verify_many_with_staging(&signers, file, &[signature], 1, &mut staged);
        assert_eq!(many.is_ok(), result.is_ok());
        if many.is_ok() {
            assert_eq!(staged, file);
        }
    }
}

fn main() {
    run(target, VALID);
}

#[test]
fn accepts_fresh_signatures() {
    let key = SecretKey::from_seed(&std::array::from_fn(|i| i as u8)).unwrap();
    let signers = [key.public_key()];
    let check = target();
    for file in [b"".as_slice(), b"contents"] {
        let flat = key.sign(file).unwrap();
        let mut indexed = Vec::new();
        key.sign_indexed(file, std::io::Cursor::new(Vec::new()), &mut indexed)
            .unwrap();
        for signature in [flat.as_slice(), indexed.as_slice()] {
            assert!(std::ptr::eq(
                verify(&signers, file, signature).unwrap(),
                &signers[0]
            ));
            let mut changed = signature.to_vec();
            changed[32] ^= 1;
            assert!(matches!(
                verify(&signers, file, &changed),
                Err(Error::InvalidSignature)
            ));
            if signature.len() > FLAT_SIGNATURE_SIZE {
                changed.copy_from_slice(signature);
                changed[FLAT_SIGNATURE_SIZE] ^= 1;
                assert!(matches!(
                    verify(&signers, file, &changed),
                    Err(Error::InvalidSignature)
                ));
            }
            let mut staged = Vec::new();
            verify_many_with_staging(&signers, file, &[signature], 1, &mut staged).unwrap();
            assert_eq!(staged, file);
            let mut input = (signature.len() as u16).to_le_bytes().to_vec();
            input.extend_from_slice(signature);
            input.extend_from_slice(file);
            check(&input);
            if !file.is_empty() {
                input.push(0);
                check(&input);
                assert!(matches!(
                    verify(&signers, &input[2 + signature.len()..], signature),
                    Err(Error::InvalidSignature)
                ));
            }
        }
    }
}

#[test]
fn replay_corpus() {
    actual_trash_fuzz::replay(env!("CARGO_BIN_NAME"), target());
}
