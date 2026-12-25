#![no_main]

use std::sync::LazyLock;

use actual_trash::{Argon2Params, Error, MAX_PASSPHRASE_LEN, Passphrase, PublicKeySet, SecretKey};
use actual_trash_fuzz::{
    Cursor,
    fixtures::pub_set,
    keys::{EXP, NOW, seeded_key},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use libfuzzer_sys::fuzz_target;

struct KeyFixtures {
    password: Passphrase,
    pub_encoded: [Vec<u8>; 3],
    pub_raw: [Vec<u8>; 3],
}

fn key_fixtures() -> &'static KeyFixtures {
    static FIXTURE: LazyLock<KeyFixtures> = LazyLock::new(|| {
        let password = Passphrase::new("test").unwrap();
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
        KeyFixtures {
            password,
            pub_encoded,
            pub_raw,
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
                // Build a candidate near SecretKey::MIN_ENCRYPTED_LEN (318 chars -> 238 raw bytes).
                let mut v = vec![b'A'; SecretKey::MIN_ENCRYPTED_LEN];
                let v_len = v.len();
                let start = pos % v_len;
                for (i, &b) in raw.iter().take(v_len).enumerate() {
                    v[(start + i) % v_len] = b;
                }
                v
            }
        };

        // 1. Passphrase::new invariant over valid UTF-8 strings.
        if let Ok(text) = std::str::from_utf8(&candidate) {
            let res = Passphrase::new(text);
            let should_accept =
                !text.starts_with('\u{feff}') && (1..=MAX_PASSPHRASE_LEN).contains(&text.len());
            assert_eq!(res.is_ok(), should_accept);
            if !should_accept {
                assert!(matches!(res, Err(Error::InvalidPassphrase)));
            }
        }

        // 2. PublicKeySet::decode & FromStr canonical round-trip invariant.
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

        // 3. SecretKey::decrypt panic-freedom & pre-Argon2 rejection (guard against
        // accidentally running a 512 MiB Argon2id derivation if the fuzzer synthesizes
        // valid version + large cost parameters).
        let stripped = candidate.strip_suffix(b"\n").unwrap_or(&candidate);
        let expensive_valid_header = (SecretKey::MIN_ENCRYPTED_LEN..=SecretKey::MAX_ENCRYPTED_LEN)
            .contains(&stripped.len())
            && URL_SAFE_NO_PAD.decode(stripped).is_ok_and(|decoded| {
                decoded.len() >= 238 && (decoded.len() - 238).is_multiple_of(80) && decoded[0] == 1 && {
                    let m = u32::from_be_bytes(decoded[1..5].try_into().unwrap());
                    let t = u32::from_be_bytes(decoded[5..9].try_into().unwrap());
                    let p = u32::from_be_bytes(decoded[9..13].try_into().unwrap());
                    Argon2Params::new(m, t, p).is_ok()
                }
            });
        if !expensive_valid_header {
            assert!(matches!(
                SecretKey::decrypt(&candidate, &fixtures.password),
                Err(Error::InvalidKey)
            ));
        }
    }
);
