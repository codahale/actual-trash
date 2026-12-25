#![no_main]

use std::sync::LazyLock;

use actual_trash::{
    Error, Identity, PublicKeySet, SecretKey,
    keyring::{
        Argon2Params, Error as KeyringError, IdentityRef, Keyring, MAX_NICKNAME_LEN,
        MAX_PASSPHRASE_LEN, Nickname, Passphrase, is_hex_identity,
    },
};
use actual_trash_fuzz::{
    Cursor,
    fixtures::pub_set,
    keys::{EXP, NOW, seeded_key},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use libfuzzer_sys::fuzz_target;

struct KeyFixtures {
    pub_encoded: [Vec<u8>; 3],
    pub_raw: [Vec<u8>; 3],
    identity_hex: Vec<u8>,
}

fn key_fixtures() -> &'static KeyFixtures {
    static FIXTURE: LazyLock<KeyFixtures> = LazyLock::new(|| {
        let pk_0 = SecretKey::from_slh_seed(&[9; 96]).public_key_set().unwrap();
        let pk_1 = pub_set(1).clone();
        let mut sk_3 = seeded_key(1);
        sk_3.add_kem_seed(&[0x21; 64], NOW + 100, EXP + 100)
            .unwrap();
        sk_3.add_kem_seed(&[0x22; 64], NOW + 200, EXP + 200)
            .unwrap();
        let pk_3 = sk_3.public_key_set().unwrap();

        let pub_encoded = [
            pk_0.encode().into_bytes(),
            pk_1.encode().into_bytes(),
            pk_3.encode().into_bytes(),
        ];
        let pub_raw = [
            URL_SAFE_NO_PAD.decode(&pub_encoded[0]).unwrap(),
            URL_SAFE_NO_PAD.decode(&pub_encoded[1]).unwrap(),
            URL_SAFE_NO_PAD.decode(&pub_encoded[2]).unwrap(),
        ];
        let identity_hex = pk_1.identity().to_hex().into_bytes();
        KeyFixtures {
            pub_encoded,
            pub_raw,
            identity_hex,
        }
    });
    &FIXTURE
}

fuzz_target!(
    init: {
        let _ = key_fixtures();
    },
    |data: &[u8]| {
        let fixtures = key_fixtures();
        let mut input = Cursor::new(data);
        let mode = input.u8() % 5;
        let pk_sel = usize::from(input.u8()) % 3;
        let pos = input.u32() as usize;
        let raw = input.rest();

        let candidate: Vec<u8> = match mode {
            0 => raw.to_vec(),
            1 => {
                // Stretch near MAX_PASSPHRASE_LEN (4096) to test UTF-8/BOM/length limits.
                let mut v = vec![b'a'; MAX_PASSPHRASE_LEN.saturating_sub(raw.len() % 16)];
                v.extend_from_slice(raw);
                v
            }
            2 => {
                // Splice raw bytes at an arbitrary offset into a c=0, c=1, or c=3 PublicKeySet
                // so mutations reach KEM entries, timestamps, SLH-DSA signature, and tail bits.
                let mut v = fixtures.pub_encoded[pk_sel].clone();
                if !raw.is_empty() {
                    let start = pos % v.len();
                    for (i, &b) in raw.iter().enumerate() {
                        let idx = start + i;
                        if idx < v.len() {
                            v[idx] ^= b;
                        } else {
                            v.push(b);
                        }
                    }
                }
                v
            }
            3 => {
                // Mutate decoded raw .pub bytes (header, KEM count/keys/windows, signature)
                // and re-encode as canonical base64url to attack binary .pub validation directly.
                let mut decoded = fixtures.pub_raw[pk_sel].clone();
                if !raw.is_empty() {
                    let start = pos % decoded.len();
                    for (i, &b) in raw.iter().take(256).enumerate() {
                        let idx = start + i;
                        if idx < decoded.len() {
                            decoded[idx] ^= b;
                        }
                    }
                }
                URL_SAFE_NO_PAD.encode(decoded).into_bytes()
            }
            _ => {
                // Mutate a valid 128-char hex Identity to test case-insensitivity and boundary rejections.
                let mut v = fixtures.identity_hex.clone();
                if !raw.is_empty() {
                    let v_len = v.len();
                    let start = pos % v_len;
                    for (i, &b) in raw.iter().take(v_len).enumerate() {
                        v[(start + i) % v_len] = b;
                    }
                }
                v
            }
        };

        // 1. Passphrase::new and Passphrase::from_input_bytes invariants.
        if let Ok(text) = std::str::from_utf8(&candidate) {
            let res = Passphrase::new(text);
            let should_accept =
                !text.starts_with('\u{feff}') && (1..=MAX_PASSPHRASE_LEN).contains(&text.len());
            assert_eq!(res.is_ok(), should_accept);
            if !should_accept {
                assert!(matches!(res, Err(KeyringError::InvalidPassphrase)));
            }
        }
        let input_res = Passphrase::from_input_bytes(&candidate);
        let expected_input_ok = candidate.len() <= MAX_PASSPHRASE_LEN + 2 && {
            let trimmed = candidate
                .strip_suffix(b"\r\n")
                .or_else(|| candidate.strip_suffix(b"\n"))
                .unwrap_or(&candidate);
            std::str::from_utf8(trimmed).is_ok_and(|s| {
                !s.starts_with('\u{feff}') && (1..=MAX_PASSPHRASE_LEN).contains(&s.len())
            })
        };
        assert_eq!(input_res.is_ok(), expected_input_ok);
        if !expected_input_ok {
            assert!(matches!(input_res, Err(KeyringError::InvalidPassphrase)));
        }

        // 2. Keyring::envelope_params and payload codec invariants over arbitrary bytes.
        let env_res = Keyring::envelope_params(&candidate);
        let expected_env = if candidate.len() >= 115
            && candidate.len() <= Keyring::MAX_FILE_SIZE
            && candidate.starts_with(b"ATSKDB\x01")
        {
            let m = u32::from_be_bytes(candidate[7..11].try_into().unwrap());
            let t = u32::from_be_bytes(candidate[11..15].try_into().unwrap());
            let p = u32::from_be_bytes(candidate[15..19].try_into().unwrap());
            Argon2Params::new(m, t, p).ok()
        } else {
            None
        };
        assert_eq!(env_res.ok(), expected_env);
        let _ = Keyring::validate_payload_bytes(&candidate);

        // 3. Identity::from_hex, Nickname::new, and IdentityRef::parse invariants.
        if let Ok(text) = std::str::from_utf8(&candidate) {
            let id_res = Identity::from_hex(text);
            assert_eq!(text.parse::<Identity>().is_ok(), id_res.is_ok());
            let is_hex = is_hex_identity(text);
            assert_eq!(id_res.is_ok(), is_hex);
            if let Ok(id) = id_res {
                assert_eq!(id.to_hex(), text.to_ascii_lowercase());
                assert_eq!(Identity::from_hex(&id.to_hex()).unwrap(), id);
            } else {
                assert!(matches!(id_res, Err(Error::InvalidKey)));
            }

            let nick_res = Nickname::new(text);
            let should_be_nick = !text.is_empty()
                && text.len() <= MAX_NICKNAME_LEN
                && !text.starts_with('\u{feff}')
                && text.trim() == text
                && !text.chars().any(char::is_control)
                && !is_hex;
            assert_eq!(nick_res.is_ok(), should_be_nick);
            if !should_be_nick {
                assert!(matches!(nick_res, Err(KeyringError::InvalidNickname(_))));
            }
            let ref_res = IdentityRef::parse(text);
            assert_eq!(ref_res.is_ok(), is_hex || should_be_nick);
        }

        // 4. PublicKeySet::decode & FromStr canonical round-trip invariant.
        let pk_res = PublicKeySet::decode(&candidate);
        if let Ok(text) = std::str::from_utf8(&candidate) {
            assert_eq!(text.parse::<PublicKeySet>().is_ok(), pk_res.is_ok());
        }
        if let Ok(pk) = pk_res {
            let stripped = candidate.strip_suffix(b"\n").unwrap_or(&candidate);
            assert_eq!(pk.encode().as_bytes(), stripped);
            assert_eq!(PublicKeySet::decode(pk.encode().as_bytes()).unwrap(), pk);
        } else {
            assert!(matches!(pk_res, Err(Error::InvalidKey)));
        }
    }
);
