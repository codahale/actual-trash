use super::*;
use actual_trash::{Argon2Params, MAX_PASSPHRASE_LEN, Passphrase, verify_range};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

#[test]
fn arbitrary_key_and_passphrase_text() {
    let (_, public) = keys();
    let password = Passphrase::new("test").unwrap();
    let valid_pk = public[0].encode().into_bytes();

    // Fuzz raw bytes plus length-extended inputs crossing 4096 and 5547 bytes.
    let inputs = (0u8..4, produce_with::<Vec<u8>>().len(0..=512));
    property!(inputs).for_each(|(mode, raw)| {
        let candidate: Vec<u8> = match mode {
            0 => raw,
            1 => {
                // Stretch near MAX_PASSPHRASE_LEN (4096) to test UTF-8/BOM/length limits.
                let mut v = vec![b'a'; MAX_PASSPHRASE_LEN.saturating_sub(raw.len() % 16)];
                v.extend_from_slice(&raw);
                v
            }
            2 => {
                // Start near PublicKey::ENCODED_LEN (5547) and splice raw bytes into the tail/head.
                let mut v = valid_pk.clone();
                for (dst, &b) in v.iter_mut().zip(&raw) {
                    *dst ^= b;
                }
                if let Some(&extra) = raw.last()
                    && extra & 1 == 1
                {
                    v.push(extra);
                }
                v
            }
            _ => {
                // Build a 231-byte candidate near SecretKey::ENCRYPTED_LEN.
                let mut v = vec![b'A'; SecretKey::ENCRYPTED_LEN];
                for (dst, &b) in v.iter_mut().zip(&raw) {
                    *dst = b;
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
            if should_accept {
                assert!(res.is_ok());
            } else {
                assert!(matches!(res, Err(Error::InvalidPassphrase)));
            }
        }

        // 2. PublicKey::decode & FromStr canonical round-trip invariant.
        let pk_res = PublicKey::decode(&candidate);
        if let Ok(text) = std::str::from_utf8(&candidate) {
            assert_eq!(text.parse::<PublicKey>().is_ok(), pk_res.is_ok());
        }
        if let Ok(pk) = pk_res {
            let stripped = candidate.strip_suffix(b"\n").unwrap_or(&candidate);
            assert_eq!(pk.encode().as_bytes(), stripped);
            assert_eq!(PublicKey::decode(pk.encode().as_bytes()).unwrap(), pk);
        } else {
            assert!(matches!(pk_res, Err(Error::InvalidKey)));
        }

        // 3. SecretKey::decrypt panic-freedom & pre-Argon2 rejection (guard against
        // accidentally running a 512 MiB Argon2id derivation if the fuzzer synthesizes
        // valid version + large cost parameters).
        let stripped = candidate.strip_suffix(b"\n").unwrap_or(&candidate);
        let expensive_valid_header = stripped.len() == SecretKey::ENCRYPTED_LEN
            && URL_SAFE_NO_PAD.decode(stripped).is_ok_and(|raw| {
                raw.len() == 173 && raw[0] == 1 && {
                    let m = u32::from_be_bytes(raw[1..5].try_into().unwrap());
                    let t = u32::from_be_bytes(raw[5..9].try_into().unwrap());
                    let p = u32::from_be_bytes(raw[9..13].try_into().unwrap());
                    Argon2Params::new(m, t, p).is_ok()
                }
            });
        if !expensive_valid_header {
            assert!(matches!(
                SecretKey::decrypt(&candidate, &password),
                Err(Error::InvalidKey)
            ));
        }
    });
}

#[test]
fn arbitrary_frames_and_signatures_fail_opaquely() {
    let (keys, public) = keys();
    let inputs = (
        produce_with::<Vec<u8>>().len(0..=4096),
        produce::<u16>(),
        produce::<u16>(),
    );
    property!(inputs).for_each(|(bytes, off, len)| {
        // Encrypted message entrypoints: panic-free, zero leaked plaintext, opaque rejection.
        assert!(matches!(
            authenticate(keys, public, bytes.as_slice()),
            Err(Error::InvalidMessage)
        ));
        let mut out = Vec::new();
        assert!(matches!(
            decrypt(keys, public, bytes.as_slice(), &mut out),
            Err(Error::InvalidMessage)
        ));
        assert!(out.is_empty());
        assert!(matches!(
            decrypt_reader(keys, public, Cursor::new(bytes.as_slice())),
            Err(Error::InvalidMessage)
        ));

        // Detached signature entrypoints: panic-free, zero leaked bytes, opaque rejection.
        assert!(matches!(
            verify(public, bytes.as_slice(), &bytes),
            Err(Error::InvalidSignature)
        ));
        out.clear();
        assert!(matches!(
            verify_reader(public, bytes.as_slice(), bytes.as_slice(), &mut out),
            Err(Error::InvalidSignature)
        ));
        assert!(out.is_empty());
        out.clear();
        assert!(matches!(
            verify_stream(public, bytes.as_slice(), bytes.as_slice(), &mut out),
            Err(Error::InvalidSignature)
        ));
        assert!(out.is_empty());
        out.clear();
        assert!(matches!(
            verify_range(
                public,
                Cursor::new(bytes.as_slice()),
                Cursor::new(bytes.as_slice()),
                u64::from(off),
                Some(u64::from(len)),
                &mut out,
            ),
            Err(Error::InvalidSignature | Error::InvalidLength)
        ));
        assert!(out.is_empty());
        if bytes.len() < FLAT {
            assert!(matches!(
                strip_index(bytes.as_slice()),
                Err(Error::InvalidSignature)
            ));
        }
    });
}
