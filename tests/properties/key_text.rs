use super::*;
use actual_trash::{Argon2Params, Passphrase};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

fn key_text_fixture() -> (
    &'static PublicKeySet,
    &'static Passphrase,
    &'static str,
    &'static str,
    &'static str,
) {
    static FIXTURE: std::sync::LazyLock<(Passphrase, String, String, String)> =
        std::sync::LazyLock::new(|| {
            let ring = key_ring();
            let password = Passphrase::new("test").unwrap();
            let params = Argon2Params::new(32_768, 2, 1).unwrap();
            let stored = ring.secret[1]
                .encrypt_with_params(&password, params)
                .unwrap();
            let signing_only = SecretKey::from_slh_seed(&[9; 96])
                .encrypt_with_params(&password, params)
                .unwrap();
            let encoded = ring.pub_sets[1].encode();
            assert_eq!(encoded.len(), 41_923);
            assert_eq!(stored.len(), 424);
            assert_eq!(signing_only.len(), SecretKey::MIN_ENCRYPTED_LEN);
            (password, encoded, stored, signing_only)
        });
    let ring = key_ring();
    let (password, encoded, stored, signing_only) = &*FIXTURE;
    (
        &ring.pub_sets[1],
        password,
        encoded.as_str(),
        stored.as_str(),
        signing_only.as_str(),
    )
}

fn check_key_text(drop: usize, suffix: &[u8], replace: Option<(usize, u8)>) {
    let (public, password, encoded, stored, _) = key_text_fixture();
    let edit = |text: &str| {
        let mut bytes = text.as_bytes()[..text.len().saturating_sub(drop)].to_vec();
        if let Some((position, byte)) = replace
            && !bytes.is_empty()
        {
            let at = index(position, bytes.len());
            bytes[at] = byte;
        }
        bytes.extend_from_slice(suffix);
        bytes
    };
    let pk_bytes = edit(encoded);
    let sk_bytes = edit(stored);
    let pk = PublicKeySet::decode(&pk_bytes);
    let sk = SecretKey::decrypt(&sk_bytes, password);
    let unchanged_pk = pk_bytes == encoded.as_bytes()
        || (pk_bytes.len() == encoded.len() + 1
            && pk_bytes.starts_with(encoded.as_bytes())
            && pk_bytes.ends_with(b"\n"));
    let unchanged_sk = sk_bytes == stored.as_bytes()
        || (sk_bytes.len() == stored.len() + 1
            && sk_bytes.starts_with(stored.as_bytes())
            && sk_bytes.ends_with(b"\n"));

    if unchanged_pk {
        assert_eq!(pk.unwrap(), *public);
    } else {
        assert!(matches!(pk, Err(Error::InvalidKey)));
    }
    if unchanged_sk {
        assert_eq!(sk.unwrap().identity(), public.identity());
    } else {
        assert!(matches!(sk, Err(Error::InvalidKey)));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, bolero::TypeGenerator)]
enum KeyTextEdit {
    Drop,
    ReplacePunctuation,
    ReplaceAny,
    Suffix,
}

fn key_text_inputs() -> impl ValueGenerator<Output = (KeyTextEdit, u8, u8, usize, Vec<u8>)> {
    (
        produce::<KeyTextEdit>(),
        1u8..=8,
        one_of((one_value_of(*b"=+/ \r\n\0\xff"), produce::<u8>())),
        positions(),
        produce_with::<Vec<u8>>().len(1..=8),
    )
}

#[test]
fn short_inputs_cover_key_text_edits() {
    let cases = short_cases::<4, _>((produce::<KeyTextEdit>(), 1u8..=8, produce::<u8>()));
    use KeyTextEdit::*;
    for mode in [Drop, ReplacePunctuation, ReplaceAny, Suffix] {
        assert!(
            cases.iter().any(|&(m, ..)| m == mode),
            "short inputs missed {mode:?}"
        );
    }
}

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

#[test]
fn key_text_accepts_only_canonical_encoding_and_optional_lf() {
    property!(key_text_inputs()).for_each(|(mode, drop, byte, position, suffix)| match mode {
        KeyTextEdit::Drop => check_key_text(usize::from(drop), b"", None),
        KeyTextEdit::ReplacePunctuation => {
            let punct = b"=+/ \r\n\0\xff"[usize::from(byte) % 8];
            check_key_text(0, b"", Some((position, punct)));
        }
        KeyTextEdit::ReplaceAny => {
            // Avoid accidentally triggering an expensive Argon2id derivation with
            // valid header parameters by checking only PublicKeySet when mutating inside
            // valid base64url bytes, or check both when the byte is invalid base64.
            let (_, password, encoded, stored, _) = key_text_fixture();
            let mut pk_bytes = encoded.as_bytes().to_vec();
            let at = index(position, pk_bytes.len());
            pk_bytes[at] = byte;
            if let Ok(decoded) = PublicKeySet::decode(&pk_bytes) {
                assert_eq!(decoded.encode().as_bytes(), pk_bytes.as_slice());
            } else {
                assert_ne!(pk_bytes.as_slice(), encoded.as_bytes());
            }
            if !byte.is_ascii_alphanumeric() && byte != b'-' && byte != b'_' {
                let mut sk_bytes = stored.as_bytes().to_vec();
                let sk_at = index(position, sk_bytes.len());
                sk_bytes[sk_at] = byte;
                assert!(matches!(
                    SecretKey::decrypt(&sk_bytes, password),
                    Err(Error::InvalidKey)
                ));
            }
        }
        KeyTextEdit::Suffix => check_key_text(0, &suffix, None),
    });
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

fn param_inputs() -> impl ValueGenerator<Output = (u8, u32, u32, u32)> {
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

    // Branch 0 picks all four parameters from boundary tables in 4 bytes total;
    // branch 1 allows arbitrary full-width u8/u32 values.
    let bounded = (0u8..4, 0u8..8, 0u8..8, 0u8..8).map_gen(|(v, m, t, p)| {
        (
            VERSIONS[usize::from(v)],
            MEMORY[usize::from(m)],
            PASSES[usize::from(t)],
            LANES[usize::from(p)],
        )
    });
    let arbitrary = (
        produce::<u8>(),
        produce::<u32>(),
        produce::<u32>(),
        produce::<u32>(),
    );
    one_of((bounded, arbitrary))
}

#[test]
fn short_inputs_cover_stored_parameter_bounds() {
    let cases = short_cases::<5, _>(param_inputs());
    assert!(cases.iter().any(|&(v, ..)| v != 1));
    assert!(cases.iter().any(|&(v, ..)| v == 1));
    assert!(cases.iter().any(|&(_, m, ..)| m < 32_768));
    assert!(cases.iter().any(|&(_, m, ..)| m > 524_288));
    assert!(cases.iter().any(|&(_, _, t, _)| t < 2));
    assert!(cases.iter().any(|&(_, _, t, _)| t > 8));
    assert!(cases.iter().any(|&(_, _, _, p)| p == 0));
    assert!(cases.iter().any(|&(_, _, _, p)| p > 16));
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
    property!(param_inputs())
        .for_each(|(v, m, t, p)| check_stored_params(&raw, password, v, m, t, p));
}
