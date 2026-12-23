use super::*;
use actual_trash::{Argon2Params, Passphrase};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

#[test]
fn key_text_accepts_only_canonical_encoding_and_optional_lf() {
    let (keys, public) = keys();
    let password = Passphrase::new("test").unwrap();
    let stored = keys[0]
        .encrypt_with_params(&password, Argon2Params::new(32_768, 2, 1).unwrap())
        .unwrap();
    let encoded = public[0].encode();
    assert_eq!(encoded.len(), PublicKey::ENCODED_LEN);
    assert_eq!(stored.len(), SecretKey::ENCRYPTED_LEN);
    let check = |drop: usize, suffix: &[u8], replace: Option<(usize, u8)>| {
        let edit = |text: &str| {
            let mut bytes = text.as_bytes()[..text.len().saturating_sub(drop)].to_vec();
            if let Some((position, byte)) = replace {
                let at = index(position, bytes.len());
                bytes[at] = byte;
            }
            bytes.extend_from_slice(suffix);
            bytes
        };
        let pk = PublicKey::decode(&edit(&encoded));
        let sk = SecretKey::decrypt(&edit(&stored), &password);
        if drop == 0 && replace.is_none() && matches!(suffix, b"" | b"\n") {
            assert_eq!(pk.unwrap(), public[0]);
            assert_eq!(sk.unwrap().public_key(), public[0]);
        } else {
            assert!(matches!(pk, Err(Error::InvalidKey)));
            assert!(matches!(sk, Err(Error::InvalidKey)));
        }
    };
    for suffix in [
        b"".as_slice(),
        b"\n",
        b"\r",
        b"\r\n",
        b"\n\n",
        b"=",
        b"A",
        b"\nA",
    ] {
        check(0, suffix, None);
    }
    check(1, b"", None);
    check(usize::MAX, b"", None);
    // Set an unused low bit in the last base64 digit of each encoding.
    let noncanonical = |text: &str| {
        let alphabet = base64::alphabet::URL_SAFE.as_str().as_bytes();
        let mut bytes = text.as_bytes().to_vec();
        let last = bytes.last_mut().unwrap();
        let digit = alphabet.iter().position(|c| c == last).unwrap();
        *last = alphabet[digit | 1];
        assert_ne!(bytes, text.as_bytes());
        bytes
    };
    assert!(matches!(
        PublicKey::decode(&noncanonical(&encoded)),
        Err(Error::InvalidKey)
    ));
    assert!(matches!(
        SecretKey::decrypt(&noncanonical(&stored), &password),
        Err(Error::InvalidKey)
    ));
    let inputs = (
        1usize..=8,
        produce::<usize>(),
        one_value_of(*b"=+/ \r\n\0\xff"),
        produce_with::<Vec<u8>>().len(2..=8),
    );
    property!(inputs).for_each(|(drop, position, byte, suffix)| {
        check(drop, b"", None);
        check(0, b"", Some((position, byte)));
        check(0, &suffix, None);
    });
}

#[test]
fn stored_parameters_are_checked_before_derivation() {
    let password = Passphrase::new("test").unwrap();
    let (keys, _) = keys();
    let stored = keys[0]
        .encrypt_with_params(&password, Argon2Params::new(32_768, 2, 1).unwrap())
        .unwrap();
    let raw = URL_SAFE_NO_PAD.decode(stored).unwrap();
    assert_eq!(raw.len(), 173);
    assert_eq!(raw[0], 1);
    for bad_version in [0u8, 2, 255] {
        let mut bytes = raw.clone();
        bytes[0] = bad_version;
        let text = URL_SAFE_NO_PAD.encode(bytes);
        assert!(matches!(
            SecretKey::decrypt(text.as_bytes(), &password),
            Err(Error::InvalidKey)
        ));
    }
    let check = |memory: u32, passes: u32, lanes: u32| {
        let params = Argon2Params::new(memory, passes, lanes);
        if (32_768..=524_288).contains(&memory)
            && (2..=8).contains(&passes)
            && (1..=16).contains(&lanes)
        {
            // Check large valid settings without deriving a key.
            let params = params.unwrap();
            assert_eq!(
                (params.memory_kib(), params.iterations(), params.lanes()),
                (memory, passes, lanes)
            );
        } else {
            assert!(matches!(params, Err(Error::InvalidArgon2Params)));
            let mut bytes = raw.clone();
            bytes[1..13]
                .copy_from_slice([memory, passes, lanes].map(u32::to_be_bytes).as_flattened());
            let text = URL_SAFE_NO_PAD.encode(bytes);
            assert!(matches!(
                SecretKey::decrypt(text.as_bytes(), &password),
                Err(Error::InvalidKey)
            ));
        }
    };
    let memory = [
        0,
        32_767,
        32_768,
        32_769,
        524_287,
        524_288,
        524_289,
        u32::MAX,
    ];
    let passes = [0, 1, 2, 3, 7, 8, 9, u32::MAX];
    let lanes = [0, 1, 2, 15, 16, 17, u32::MAX];
    for m in memory {
        check(m, 2, 1);
    }
    for t in passes {
        check(32_768, t, 1);
    }
    for p in lanes {
        check(32_768, 2, p);
    }
    // Keep the original low costs for changes to version, salt, kcm, seed and tag.
    let changed = |at: usize| {
        let mut bytes = raw.clone();
        bytes[at] ^= 1;
        let text = URL_SAFE_NO_PAD.encode(bytes);
        assert!(matches!(
            SecretKey::decrypt(text.as_bytes(), &password),
            Err(Error::InvalidKey)
        ));
    };
    for at in [0, 13, 28, 29, 92, 93, 156, 157, 172] {
        changed(at);
    }
    let inputs = (
        one_value_of(memory),
        one_value_of(passes),
        one_value_of(lanes),
        13..raw.len(),
    );
    property!(inputs).for_each(|(m, t, p, at)| {
        check(m, t, p);
        changed(at);
    });
}
