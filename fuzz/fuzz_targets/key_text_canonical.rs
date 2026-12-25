#![no_main]

use actual_trash::{Error, PublicKeySet, SecretKey};
use actual_trash_fuzz::{
    Cursor,
    key_text::{check_key_text, key_text_fixture},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        let _ = key_text_fixture();
    },
    |data: &[u8]| {
    let mut input = Cursor::new(data);
    let mode = input.u8() % 4;
    let drop = usize::from(input.u8() % 8) + 1;
    let byte = input.u8();
    let position = input.u32() as usize;
    let rest = input.rest();

    match mode {
        0 => check_key_text(drop, b"", None),
        1 => {
            let punct = b"=+/ \r\n\0\xff"[usize::from(byte) % 8];
            check_key_text(0, b"", Some((position, punct)));
        }
        2 => {
            // Avoid accidentally triggering an expensive Argon2id derivation with
            // valid header parameters by checking only PublicKeySet when mutating inside
            // valid base64url bytes, or check both when the byte is invalid base64.
            let (_, password, encoded, stored, _) = key_text_fixture();
            let mut pk_bytes = encoded.as_bytes().to_vec();
            let at = position % pk_bytes.len();
            pk_bytes[at] = byte;
            if let Ok(decoded) = PublicKeySet::decode(&pk_bytes) {
                assert_eq!(decoded.encode().as_bytes(), pk_bytes.as_slice());
            } else {
                assert_ne!(pk_bytes.as_slice(), encoded.as_bytes());
            }
            if !byte.is_ascii_alphanumeric() && byte != b'-' && byte != b'_' {
                let mut sk_bytes = stored.as_bytes().to_vec();
                let sk_at = position % sk_bytes.len();
                sk_bytes[sk_at] = byte;
                assert!(matches!(
                    SecretKey::decrypt(&sk_bytes, password),
                    Err(Error::InvalidKey)
                ));
            }
        }
        _ => {
            let suffix = if rest.is_empty() {
                std::slice::from_ref(&byte)
            } else {
                &rest[..rest.len().min(8)]
            };
            check_key_text(0, suffix, None);
        }
    }
});
