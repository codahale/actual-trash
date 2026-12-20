#![forbid(unsafe_code)]

use actual_trash::PublicKey;
use actual_trash_fuzz::run;

const VALID: &[u8] = include_bytes!("../../corpus/public_key_bytes/valid");

fn target() -> impl Fn(&[u8]) {
    move |input| {
        if input.len() > PublicKey::ENCODED_LEN + 2 {
            return;
        }
        let canonical = input.strip_suffix(b"\n").unwrap_or(input);
        let result = PublicKey::decode(input);
        if canonical == VALID {
            assert!(result.is_ok());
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
