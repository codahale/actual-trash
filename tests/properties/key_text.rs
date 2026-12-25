use super::{
    key_text_support::{check_key_text, key_text_fixture},
    *,
};

#[test]
fn key_text_canonical_boundaries() {
    let (_, encoded, signing_only) = key_text_fixture();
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
        check_key_text(0, suffix, None);
    }
    check_key_text(1, b"", None);
    check_key_text(usize::MAX, b"", None);
    // Flip an unused low bit in the last base64 digit of encodings whose raw length is not 0 mod 3:
    // PublicKeySet (c=1 -> 31,442 B, 2 mod 3) and signing-only PublicKeySet (c=0 -> 29,858 B, 2 mod 3).
    let noncanonical = |text: &str| {
        let alphabet = base64::alphabet::URL_SAFE.as_str().as_bytes();
        let mut bytes = text.as_bytes().to_vec();
        let last = bytes.last_mut().unwrap();
        let digit = alphabet.iter().position(|c| c == last).unwrap();
        *last = alphabet[digit ^ 1];
        assert_ne!(bytes, text.as_bytes());
        bytes
    };
    assert!(matches!(
        PublicKeySet::decode(&noncanonical(encoded)),
        Err(Error::InvalidKey)
    ));
    assert!(matches!(
        PublicKeySet::decode(&noncanonical(signing_only)),
        Err(Error::InvalidKey)
    ));
}

#[cfg(feature = "keyring")]
fn check_argon2_params(memory: u32, passes: u32, lanes: u32) {
    use actual_trash::keyring::{Argon2Params, Error as KeyringError};

    let valid_params = (32_768..=524_288).contains(&memory)
        && (2..=8).contains(&passes)
        && (1..=16).contains(&lanes);
    let params = Argon2Params::new(memory, passes, lanes);
    if valid_params {
        let params = params.unwrap();
        assert_eq!(
            (params.memory_kib(), params.iterations(), params.lanes()),
            (memory, passes, lanes)
        );
    } else {
        assert!(matches!(params, Err(KeyringError::InvalidArgon2Params)));
    }
}

#[cfg(feature = "keyring")]
fn param_inputs() -> impl Strategy<Value = (u32, u32, u32)> {
    const MEMORY: [u32; 8] = [
        0,
        32_767,
        32_768,
        32_769,
        524_287,
        524_288,
        524_289,
        u32::MAX,
    ];
    const PASSES: [u32; 8] = [0, 1, 2, 3, 7, 8, 9, u32::MAX];
    const LANES: [u32; 8] = [0, 1, 2, 15, 16, 17, 18, u32::MAX];

    let bounded = (
        prop::sample::select(&MEMORY[..]),
        prop::sample::select(&PASSES[..]),
        prop::sample::select(&LANES[..]),
    );
    let arbitrary = (any::<u32>(), any::<u32>(), any::<u32>());
    prop_oneof![bounded, arbitrary]
}

#[cfg(feature = "keyring")]
#[test]
fn argon2_parameters_match_spec_bounds() {
    for m in [
        0,
        32_767,
        32_768,
        32_769,
        524_287,
        524_288,
        524_289,
        u32::MAX,
    ] {
        check_argon2_params(m, 2, 1);
    }
    for t in [0, 1, 2, 3, 7, 8, 9, u32::MAX] {
        check_argon2_params(32_768, t, 1);
    }
    for p in [0, 1, 2, 15, 16, 17, u32::MAX] {
        check_argon2_params(32_768, 2, p);
    }
    proptest!(proptest_config(64, file!()), |((m, t, p) in param_inputs())| {
        check_argon2_params(m, t, p);
    });
}
