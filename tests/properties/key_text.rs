use super::{
    key_text_support::{check_key_text, key_text_fixture},
    *,
};
use actual_trash::{Argon2Params, Passphrase};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

#[test]
fn key_text_canonical_boundaries() {
    let (_, password, encoded, _, signing_only) = key_text_fixture();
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
    // PublicKeySet (c=1 -> 31,442 B, 2 mod 3) and signing-only SecretKey (c=0 -> 238 B, 1 mod 3).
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
        SecretKey::decrypt(&noncanonical(signing_only), password),
        Err(Error::InvalidKey)
    ));
}

fn check_stored_params(
    raw: &[u8],
    password: &Passphrase,
    version: u8,
    memory: u32,
    passes: u32,
    lanes: u32,
) {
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
        assert!(matches!(params, Err(Error::InvalidArgon2Params)));
    }
    if version != 1 || !valid_params {
        let mut bytes = raw.to_vec();
        bytes[0] = version;
        bytes[1..13].copy_from_slice([memory, passes, lanes].map(u32::to_be_bytes).as_flattened());
        let text = URL_SAFE_NO_PAD.encode(bytes);
        assert!(matches!(
            SecretKey::decrypt(text.as_bytes(), password),
            Err(Error::InvalidKey)
        ));
    }
}

fn param_inputs() -> impl Strategy<Value = (u8, u32, u32, u32)> {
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
    const VERSIONS: [u8; 4] = [1, 0, 2, 255];

    let bounded = (
        prop::sample::select(&VERSIONS[..]),
        prop::sample::select(&MEMORY[..]),
        prop::sample::select(&PASSES[..]),
        prop::sample::select(&LANES[..]),
    );
    let arbitrary = (any::<u8>(), any::<u32>(), any::<u32>(), any::<u32>());
    prop_oneof![bounded, arbitrary]
}

#[test]
fn stored_parameters_and_field_authentication_boundaries() {
    let (_, password, _, stored, _) = key_text_fixture();
    let raw = URL_SAFE_NO_PAD.decode(stored).unwrap();
    assert_eq!(raw.len(), 318);
    assert_eq!(raw[0], 1);
    for bad_version in [0u8, 2, 255] {
        check_stored_params(&raw, password, bad_version, 32_768, 2, 1);
    }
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
        check_stored_params(&raw, password, 1, m, 2, 1);
    }
    for t in [0, 1, 2, 3, 7, 8, 9, u32::MAX] {
        check_stored_params(&raw, password, 1, 32_768, t, 1);
    }
    for p in [0, 1, 2, 15, 16, 17, u32::MAX] {
        check_stored_params(&raw, password, 1, 32_768, 2, p);
    }
    // Check authentication rejection across every field of the 318-byte stored key
    // (version, salt, kcm, encrypted sk/count/kem record, and GCM tag) at low cost.
    for at in [
        0, 13, 20, 28, 29, 60, 92, 93, 150, 220, 221, 222, 301, 302, 310, 317,
    ] {
        let mut bytes = raw.clone();
        bytes[at] ^= 1;
        let text = URL_SAFE_NO_PAD.encode(bytes);
        assert!(matches!(
            SecretKey::decrypt(text.as_bytes(), password),
            Err(Error::InvalidKey)
        ));
    }
}

#[test]
fn stored_parameters_are_checked_before_derivation() {
    let (_, password, _, stored, _) = key_text_fixture();
    let raw = URL_SAFE_NO_PAD.decode(stored).unwrap();
    proptest!(proptest_config(64, file!()), |((v, m, t, p) in param_inputs())| {
        check_stored_params(&raw, password, v, m, t, p);
    });
}
