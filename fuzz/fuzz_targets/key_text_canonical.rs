#![no_main]

use std::sync::LazyLock;

use actual_trash::{Error, PublicKeySet, SecretKey};
use actual_trash_fuzz::{
    Cursor,
    key_text::{check_key_text, key_text_fixture},
    keys::{EXP, NOW, seeded_key},
};
use libfuzzer_sys::fuzz_target;

fn extra_pub_sets() -> &'static [(PublicKeySet, String); 2] {
    static EXTRA: LazyLock<[(PublicKeySet, String); 2]> = LazyLock::new(|| {
        let pk_0 = SecretKey::from_slh_seed(&[9; 96]).public_key_set().unwrap();
        let enc_0 = pk_0.encode();
        let mut sk_3 = seeded_key(1);
        sk_3.add_kem_seed(&[0x21; 64], NOW + 100, EXP + 100)
            .unwrap();
        sk_3.add_kem_seed(&[0x22; 64], NOW + 200, EXP + 200)
            .unwrap();
        let pk_3 = sk_3.public_key_set().unwrap();
        let enc_3 = pk_3.encode();
        [(pk_0, enc_0), (pk_3, enc_3)]
    });
    &EXTRA
}

fuzz_target!(
    init: {
        let _ = key_text_fixture();
        let _ = extra_pub_sets();
    },
    |data: &[u8]| {
        let mut input = Cursor::new(data);
        let mode = input.u8() % 4;
        let pk_sel = input.u8() % 3;
        let use_signing_only_sk = input.bool();
        let drop = usize::from(input.u8() % 8) + 1;
        let byte = input.u8();
        let position = input.u32() as usize;
        let rest = input.rest();

        let (public, password, encoded_1, stored_1, signing_only_sk) = key_text_fixture();
        let extra = extra_pub_sets();
        let (expected_pk, encoded_pk): (&PublicKeySet, &str) = match pk_sel {
            0 => (public, encoded_1),
            1 => (&extra[0].0, extra[0].1.as_str()),
            _ => (&extra[1].0, extra[1].1.as_str()),
        };
        let stored_sk = if use_signing_only_sk {
            signing_only_sk
        } else {
            stored_1
        };

        if pk_sel == 0 && !use_signing_only_sk {
            match mode {
                0 => {
                    check_key_text(drop, b"", None);
                    return;
                }
                1 => {
                    let punct = b"=+/ \r\n\0\xff"[usize::from(byte) % 8];
                    check_key_text(0, b"", Some((position, punct)));
                    return;
                }
                3 => {
                    let suffix = if rest.is_empty() {
                        std::slice::from_ref(&byte)
                    } else {
                        &rest[..rest.len().min(8)]
                    };
                    check_key_text(0, suffix, None);
                    return;
                }
                _ => {}
            }
        }

        match mode {
            0 => {
                let pk_bytes = &encoded_pk.as_bytes()[..encoded_pk.len().saturating_sub(drop)];
                assert!(matches!(PublicKeySet::decode(pk_bytes), Err(Error::InvalidKey)));
                let sk_bytes = &stored_sk.as_bytes()[..stored_sk.len().saturating_sub(drop)];
                assert!(matches!(
                    SecretKey::decrypt(sk_bytes, password),
                    Err(Error::InvalidKey)
                ));
            }
            1 => {
                let punct = b"=+/ \r\n\0\xff"[usize::from(byte) % 8];
                let mut pk_bytes = encoded_pk.as_bytes().to_vec();
                let pk_at = position % pk_bytes.len();
                pk_bytes[pk_at] = punct;
                assert!(matches!(
                    PublicKeySet::decode(&pk_bytes),
                    Err(Error::InvalidKey)
                ));
                let mut sk_bytes = stored_sk.as_bytes().to_vec();
                let sk_at = position % sk_bytes.len();
                sk_bytes[sk_at] = punct;
                assert!(matches!(
                    SecretKey::decrypt(&sk_bytes, password),
                    Err(Error::InvalidKey)
                ));
            }
            2 => {
                // Avoid accidentally triggering an expensive Argon2id derivation with
                // valid header parameters by checking only PublicKeySet when mutating inside
                // valid base64url bytes, or check both when the byte is invalid base64.
                let mut pk_bytes = encoded_pk.as_bytes().to_vec();
                let at = position % pk_bytes.len();
                pk_bytes[at] = byte;
                if let Ok(decoded) = PublicKeySet::decode(&pk_bytes) {
                    assert_eq!(decoded.encode().as_bytes(), pk_bytes.as_slice());
                    assert_eq!(&decoded, expected_pk);
                } else {
                    assert_ne!(pk_bytes.as_slice(), encoded_pk.as_bytes());
                }
                if !byte.is_ascii_alphanumeric() && byte != b'-' && byte != b'_' {
                    let mut sk_bytes = stored_sk.as_bytes().to_vec();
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
                let mut pk_bytes = encoded_pk.as_bytes().to_vec();
                pk_bytes.extend_from_slice(suffix);
                if suffix == b"\n" {
                    assert_eq!(PublicKeySet::decode(&pk_bytes).unwrap(), *expected_pk);
                } else {
                    assert!(matches!(
                        PublicKeySet::decode(&pk_bytes),
                        Err(Error::InvalidKey)
                    ));
                }
                let mut sk_bytes = stored_sk.as_bytes().to_vec();
                sk_bytes.extend_from_slice(suffix);
                if suffix == b"\n" {
                    assert!(SecretKey::decrypt(&sk_bytes, password).is_ok());
                } else {
                    assert!(matches!(
                        SecretKey::decrypt(&sk_bytes, password),
                        Err(Error::InvalidKey)
                    ));
                }
            }
        }
    }
);
