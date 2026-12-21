#![forbid(unsafe_code)]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use actual_trash::{Error, Passphrase, SecretKey};
use actual_trash_fuzz::run;

// The first 64 bytes are salt, encrypted seed and tag. The rest is a passphrase.
const VALID: &[u8] = include_bytes!("../../corpus/stored_key_auth/valid");
const COSTS: [u8; 12] = [0, 0, 32, 0, 0, 0, 0, 1, 0, 0, 0, 1];

fn target() -> impl Fn(&[u8]) {
    let expected_password = Passphrase::new("sample").unwrap();
    let mut stored = [0; 76];
    stored[..12].copy_from_slice(&COSTS);
    stored[12..].copy_from_slice(&VALID[..64]);
    let expected_key = SecretKey::decrypt(
        URL_SAFE_NO_PAD.encode(stored).as_bytes(),
        &expected_password,
    )
    .unwrap()
    .public_key();

    move |input| {
        if !(64..=64 + 1024).contains(&input.len()) {
            return;
        }
        let (key_bytes, password) = input.split_at(64);
        let Ok(password) = std::str::from_utf8(password) else {
            return;
        };
        let password = match Passphrase::new(password) {
            Ok(password) => password,
            Err(Error::InvalidPassphrase) => return,
            Err(error) => panic!("unexpected passphrase error: {error}"),
        };
        let mut stored = [0; 76];
        stored[..12].copy_from_slice(&COSTS);
        stored[12..].copy_from_slice(key_bytes);
        let encoded = URL_SAFE_NO_PAD.encode(stored);
        let result = SecretKey::decrypt(encoded.as_bytes(), &password);
        if key_bytes == &VALID[..64] {
            assert_eq!(result.is_ok(), password == expected_password);
        }
        match result {
            Ok(key) if key_bytes == &VALID[..64] => {
                assert_eq!(key.public_key(), expected_key);
            }
            Ok(_) => {
                assert_ne!(input, include_bytes!("../../corpus/stored_key_auth/salt"));
                assert_ne!(
                    input,
                    include_bytes!("../../corpus/stored_key_auth/encrypted_seed")
                );
                assert_ne!(input, include_bytes!("../../corpus/stored_key_auth/tag"));
            }
            Err(Error::InvalidKey) => {}
            Err(error) => panic!("unexpected stored key error: {error}"),
        }
    }
}

fn main() {
    run(target, VALID);
}

#[test]
fn accepts_fresh_stored_keys() {
    let key = SecretKey::from_seed(&[7; 32]).unwrap();
    let password = Passphrase::new("another password").unwrap();
    let params = actual_trash::Argon2Params::new(8192, 1, 1).unwrap();
    let encoded = key.encrypt_with_params(&password, params).unwrap();
    let bytes = URL_SAFE_NO_PAD.decode(encoded).unwrap();
    let mut input = bytes[COSTS.len()..].to_vec();
    input.extend_from_slice(b"another password");
    target()(&input);
}

#[test]
fn replay_corpus() {
    actual_trash_fuzz::replay(env!("CARGO_BIN_NAME"), target());
}
