use super::*;
use actual_trash::{Argon2Params, Passphrase};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

#[test]
fn key_text_accepts_only_canonical_encoding_and_optional_lf() {
    let (keys, public) = keys();
    let password = Passphrase::new("test").unwrap();
    let stored = keys[0]
        .encrypt_with_params(&password, Argon2Params::new(8192, 1, 1).unwrap())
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
        .encrypt_with_params(&password, Argon2Params::new(8192, 1, 1).unwrap())
        .unwrap();
    let raw = URL_SAFE_NO_PAD.decode(stored).unwrap();
    let check = |memory: u32, passes: u32, lanes: u32| {
        let params = Argon2Params::new(memory, passes, lanes);
        if (8192..=2_097_152).contains(&memory)
            && (1..=16).contains(&passes)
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
            bytes[..12]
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
        8191,
        8192,
        8193,
        2_097_151,
        2_097_152,
        2_097_153,
        u32::MAX,
    ];
    let cost = [0, 1, 2, 15, 16, 17, u32::MAX];
    for m in memory {
        check(m, 1, 1);
    }
    for n in cost {
        check(8192, n, 1);
        check(8192, 1, n);
    }
    // Keep the original low costs for changes to the salt, encrypted seed and tag.
    let changed = |at: usize| {
        let mut bytes = raw.clone();
        bytes[at] ^= 1;
        let text = URL_SAFE_NO_PAD.encode(bytes);
        assert!(matches!(
            SecretKey::decrypt(text.as_bytes(), &password),
            Err(Error::InvalidKey)
        ));
    };
    for at in [12, 27, 28, 59, 60, 75] {
        changed(at);
    }
    let inputs = (
        one_value_of(memory),
        one_value_of(cost),
        one_value_of(cost),
        12..raw.len(),
    );
    property!(inputs).for_each(|(m, t, p, at)| {
        check(m, t, p);
        changed(at);
    });
}
