#![forbid(unsafe_code)]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use actual_trash::{Error, Passphrase, SecretKey};
use actual_trash_fuzz::run;

const VALID: &[u8] = include_bytes!("../../corpus/stored_key_bytes/valid");
const MAX_INPUT: usize = 1 + SecretKey::ENCRYPTED_LEN + 1 + 1024;

fn target() -> impl Fn(&[u8]) {
    let expected_password = Passphrase::new("sample").unwrap();
    let expected_key = SecretKey::decrypt(&VALID[1..103], &expected_password)
        .unwrap()
        .public_key();
    move |input| {
        if input.is_empty() || input.len() > MAX_INPUT {
            return;
        }
        // The first byte separates the encoded key from the passphrase bytes.
        let key_len = (input[0] as usize).min(input.len() - 1);
        let (encoded, password) = input[1..].split_at(key_len);
        if password.len() > 1024 {
            return;
        }
        let Ok(password) = std::str::from_utf8(password) else {
            return;
        };
        let password = match Passphrase::new(password) {
            Ok(password) => password,
            Err(Error::InvalidPassphrase) => return,
            Err(error) => panic!("unexpected passphrase error: {error}"),
        };

        // Malformed encodings and out-of-range costs reject before Argon2.
        // Restrict valid costs to the minimum so AFL cannot request 2 GiB.
        let canonical = encoded.strip_suffix(b"\n").unwrap_or(encoded);
        let valid_encoding = if let Ok(bytes) = URL_SAFE_NO_PAD.decode(canonical)
            && bytes.len() == 76
        {
            let memory = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
            let iterations = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
            let lanes = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
            let valid = (8192..=2_097_152).contains(&memory)
                && (1..=16).contains(&iterations)
                && (1..=16).contains(&lanes);
            if valid && (memory, iterations, lanes) != (8192, 1, 1) {
                return;
            }
            valid
        } else {
            false
        };
        let result = SecretKey::decrypt(encoded, &password);
        if canonical == &VALID[1..103] {
            assert_eq!(result.is_ok(), password == expected_password);
        }
        match result {
            Ok(key) if canonical == &VALID[1..103] => {
                assert_eq!(key.public_key(), expected_key);
            }
            Ok(_) => {
                assert!(valid_encoding);
                assert_ne!(
                    input,
                    include_bytes!("../../corpus/stored_key_bytes/bad_tag")
                );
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
    let mut input = vec![encoded.len() as u8];
    input.extend_from_slice(encoded.as_bytes());
    input.extend_from_slice(b"another password");
    target()(&input);
}

#[test]
fn replay_corpus() {
    actual_trash_fuzz::replay(env!("CARGO_BIN_NAME"), target());
}
