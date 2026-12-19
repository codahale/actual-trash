#![forbid(unsafe_code)]

use actual_trash::{Error, PublicKey};
use actual_trash_fuzz::run;

const VALID: &[u8] = include_bytes!("../../corpus/public_key_bytes/valid");

fn target() -> impl Fn(&[u8]) {
    move |input| {
        if input.len() > PublicKey::ENCODED_LEN + 2 {
            return;
        }
        let canonical = input.strip_suffix(b"\n").unwrap_or(input);
        // Other valid keys are allowed; a one-byte change to this fixture is not.
        let changed_once = canonical.len() == VALID.len()
            && canonical
                .iter()
                .zip(VALID)
                .filter(|(actual, expected)| actual != expected)
                .count()
                == 1;
        let result = PublicKey::decode(input);
        if canonical == VALID {
            assert!(result.is_ok());
        } else if changed_once {
            assert!(matches!(&result, Err(Error::InvalidKey)));
        }
        if let Ok(key) = result {
            assert_eq!(key.encode().as_bytes(), canonical);
            assert_eq!(PublicKey::decode(key.encode().as_bytes()).unwrap(), key);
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
