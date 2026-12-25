use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use verified_garbage::mlkem1024::EncapsulationKey1024;

use super::{
    Argon2Params, Passphrase, PublicKeySet, SLH_SIGNATURE_SIZE, SecretKey, decode_base64_variable,
    public::{PUB_ENTRY_SIZE, PUB_MAX_SIZE, PUB_MIN_SIZE, PUB_SIG_CTX},
    storage::{
        AD, ENVELOPE_MAGIC, ITERATIONS, KEY_COMMITMENT, LANES, MAGIC_RANGE, MEMORY_KIB,
        MIN_ENVELOPE_SIZE, SALT, open_envelope, parse_envelope_header, seal_envelope_with_salt,
    },
};
use crate::{
    Error, MAX_PASSPHRASE_LEN,
    vectors::{KEYS, REJECT},
};

#[test]
fn passphrase_raw_utf8() {
    let nfc = Passphrase::new("café").unwrap();
    let nfd = Passphrase::new("cafe\u{301}").unwrap();
    assert!(nfc != nfd);

    let unchanged = " A\u{a0}ﬁ\u{378}\nline2 ";
    assert_eq!(Passphrase::new(unchanged).unwrap().as_str(), unchanged);
}

#[test]
fn passphrase_length_limits() {
    assert!(matches!(Passphrase::new(""), Err(Error::InvalidPassphrase)));
    assert!(Passphrase::new("a").is_ok());
    assert!(Passphrase::new(&"a".repeat(MAX_PASSPHRASE_LEN)).is_ok());
    assert!(matches!(
        Passphrase::new(&"a".repeat(MAX_PASSPHRASE_LEN + 1)),
        Err(Error::InvalidPassphrase)
    ));
}

#[test]
fn key_vectors() {
    let mut key = SecretKey::from_slh_seed(&KEYS.bytes("slh_seed"));
    assert_eq!(key.raw_slh_bytes(), &KEYS.bytes::<128>("sk"));
    assert_eq!(key.identity().as_bytes(), &KEYS.bytes::<64>("vk"));
    assert_eq!(
        SecretKey::from_raw_slh_key(&KEYS.bytes("sk"))
            .unwrap()
            .identity(),
        key.identity()
    );

    let mut bad_sk = KEYS.bytes::<128>("sk");
    bad_sk[127] ^= 1;
    assert!(matches!(
        SecretKey::from_raw_slh_key(&bad_sk),
        Err(Error::InvalidKey)
    ));

    let pw = Passphrase::new(KEYS.field("passphrase")).unwrap();
    let salt = KEYS.bytes("salt");

    // Signing-only (c = 0) public key set vector.
    let pub_so = key
        .build_public_key_set(Some(&KEYS.bytes("pub_signing_only_rnd")))
        .unwrap();
    assert_eq!(pub_so.encode(), KEYS.field("public_signing_only"));
    let decoded_so = PublicKeySet::decode(KEYS.field("public_signing_only").as_bytes()).unwrap();
    assert_eq!(decoded_so, pub_so);
    assert!(decoded_so.kem_keys().is_empty());

    // Two KEM keys added in reverse ek order, sorted ascending in .pub.
    let ek_0 = KEYS.bytes::<1568>("ek_0");
    let ek_1 = KEYS.bytes::<1568>("ek_1");
    let nb0 = KEYS.u64("not_before_0");
    let na0 = KEYS.u64("not_after_0");
    let nb1 = KEYS.u64("not_before_1");
    let na1 = KEYS.u64("not_after_1");
    let (first, second) = if ek_0 < ek_1 {
        (
            (
                KEYS.bytes("kem_seed_1"),
                nb1,
                na1,
                KEYS.bytes::<64>("pkh_kem_1"),
            ),
            (
                KEYS.bytes("kem_seed_0"),
                nb0,
                na0,
                KEYS.bytes::<64>("pkh_kem_0"),
            ),
        )
    } else {
        (
            (
                KEYS.bytes("kem_seed_0"),
                nb0,
                na0,
                KEYS.bytes::<64>("pkh_kem_0"),
            ),
            (
                KEYS.bytes("kem_seed_1"),
                nb1,
                na1,
                KEYS.bytes::<64>("pkh_kem_1"),
            ),
        )
    };
    let k_a = key.add_kem_seed(&first.0, first.1, first.2).unwrap();
    assert_eq!(k_a.kem_key_hash(), &first.3);
    let k_b = key.add_kem_seed(&second.0, second.1, second.2).unwrap();
    assert_eq!(k_b.kem_key_hash(), &second.3);

    let pub_set = key
        .build_public_key_set(Some(&KEYS.bytes("pub_rnd")))
        .unwrap();
    assert_eq!(pub_set.encode(), KEYS.field("public"));
    let decoded = PublicKeySet::decode(KEYS.field("public").as_bytes()).unwrap();
    assert_eq!(decoded, pub_set);
    assert_eq!(decoded.kem_keys().len(), 2);
    assert!(
        decoded.kem_keys()[0].recipient.ek().as_bytes()
            < decoded.kem_keys()[1].recipient.ek().as_bytes()
    );
    assert_eq!(decoded.active_recipients(nb0).len(), 1);
    assert_eq!(decoded.active_recipients(nb1).len(), 2);
    assert_eq!(decoded.active_recipients(na0).len(), 1);
    assert_eq!(decoded.active_recipients(na1).len(), 0);

    // Secret keyring envelope vectors (§4.3).
    let payload = KEYS.bytes_vec("keyring_payload");
    for (field, expected_plain, params) in [
        (
            "keyring_envelope",
            payload.as_slice(),
            Argon2Params::default(),
        ),
        (
            "keyring_envelope_custom",
            payload.as_slice(),
            Argon2Params::new(81_921, 2, 3).unwrap(),
        ),
        ("keyring_envelope_empty", &[][..], Argon2Params::default()),
    ] {
        let sealed = seal_envelope_with_salt(expected_plain, &pw, params, &salt).unwrap();
        assert_eq!(sealed, KEYS.bytes_vec(field));
        assert_eq!(parse_envelope_header(&sealed).unwrap(), params);
        let (got_params, plain) = open_envelope(&sealed, &pw).unwrap();
        assert_eq!(got_params, params);
        assert_eq!(plain.as_slice(), expected_plain);
    }

    // Context separation rejections on .pub.
    for field in ["pub_detached_ctx", "pub_header_ctx"] {
        assert!(matches!(
            PublicKeySet::decode(REJECT.field(field).as_bytes()),
            Err(Error::InvalidKey)
        ));
    }
}

#[test]
fn argon2_cost_bounds_and_envelope_lengths() {
    for (m, t, p) in [(32_768, 2, 1), (524_288, 8, 16)] {
        let params = Argon2Params::new(m, t, p).unwrap();
        assert_eq!(
            (params.memory_kib(), params.iterations(), params.lanes()),
            (m, t, p)
        );
    }
    let pw = Passphrase::new("sample").unwrap();
    for (m, t, p) in [
        (32_767, 2, 1),
        (524_289, 2, 1),
        (32_768, 1, 1),
        (32_768, 9, 1),
        (32_768, 2, 0),
        (32_768, 2, 17),
        (u32::MAX, u32::MAX, u32::MAX),
    ] {
        assert!(matches!(
            Argon2Params::new(m, t, p),
            Err(Error::InvalidArgon2Params)
        ));
        let mut bytes = [0u8; MIN_ENVELOPE_SIZE];
        bytes[MAGIC_RANGE].copy_from_slice(ENVELOPE_MAGIC);
        bytes[MEMORY_KIB].copy_from_slice(&m.to_be_bytes());
        bytes[ITERATIONS].copy_from_slice(&t.to_be_bytes());
        bytes[LANES].copy_from_slice(&p.to_be_bytes());
        assert!(matches!(
            parse_envelope_header(&bytes),
            Err(Error::InvalidKey)
        ));
        assert!(matches!(open_envelope(&bytes, &pw), Err(Error::InvalidKey)));
    }

    // Truncated envelopes reject before Argon2id.
    for bad_len in [0, 7, 35, MIN_ENVELOPE_SIZE - 1] {
        let mut bytes = vec![0u8; bad_len];
        let copy = bad_len.min(ENVELOPE_MAGIC.len());
        bytes[..copy].copy_from_slice(&ENVELOPE_MAGIC[..copy]);
        assert!(matches!(
            parse_envelope_header(&bytes),
            Err(Error::InvalidKey)
        ));
        assert!(matches!(open_envelope(&bytes, &pw), Err(Error::InvalidKey)));
    }
}

#[test]
fn public_key_set_rejects_unsorted_duplicate_and_invalid_windows() {
    let mut raw = URL_SAFE_NO_PAD.decode(KEYS.field("public")).unwrap();
    let sk = SecretKey::from_slh_seed(&KEYS.bytes("slh_seed"));
    let body_len = raw.len() - SLH_SIGNATURE_SIZE;

    // Swap the two sorted entries and re-sign -> unsorted must be rejected.
    let mut unsorted = raw[..body_len].to_vec();
    let (first, second) = unsorted[66..].split_at_mut(PUB_ENTRY_SIZE);
    first.swap_with_slice(second);
    let sig = sk.sign_bytes_with_rnd(&unsorted, PUB_SIG_CTX, &[7; 32]);
    unsorted.extend_from_slice(&*sig);
    assert!(matches!(
        PublicKeySet::decode(URL_SAFE_NO_PAD.encode(&unsorted).as_bytes()),
        Err(Error::InvalidKey)
    ));

    // Duplicate entry -> rejected.
    let mut dup = raw[..body_len].to_vec();
    let entry0 = dup[66..66 + PUB_ENTRY_SIZE].to_vec();
    dup[66 + PUB_ENTRY_SIZE..].copy_from_slice(&entry0);
    let sig = sk.sign_bytes_with_rnd(&dup, PUB_SIG_CTX, &[8; 32]);
    dup.extend_from_slice(&*sig);
    assert!(matches!(
        PublicKeySet::decode(URL_SAFE_NO_PAD.encode(&dup).as_bytes()),
        Err(Error::InvalidKey)
    ));

    // Equal not_before == not_after -> rejected.
    let mut bad_win = raw[..body_len].to_vec();
    let nb = bad_win[66 + EncapsulationKey1024::SIZE..66 + EncapsulationKey1024::SIZE + 8].to_vec();
    bad_win[66 + EncapsulationKey1024::SIZE + 8..66 + PUB_ENTRY_SIZE].copy_from_slice(&nb);
    let sig = sk.sign_bytes_with_rnd(&bad_win, PUB_SIG_CTX, &[9; 32]);
    bad_win.extend_from_slice(&*sig);
    assert!(matches!(
        PublicKeySet::decode(URL_SAFE_NO_PAD.encode(&bad_win).as_bytes()),
        Err(Error::InvalidKey)
    ));

    // Flip signature byte -> rejected.
    raw[body_len] ^= 1;
    assert!(matches!(
        PublicKeySet::decode(URL_SAFE_NO_PAD.encode(&raw).as_bytes()),
        Err(Error::InvalidKey)
    ));
}

#[test]
fn kem_management_and_duplicate_d_rejection() {
    let mut key = SecretKey::from_slh_seed(&KEYS.bytes("slh_seed"));
    let seed_a = [1u8; 64];
    let mut seed_same_d = [1u8; 64];
    seed_same_d[32] ^= 1;
    let k1 = key.add_kem_seed(&seed_a, 100, 200).unwrap();
    assert!(matches!(
        key.add_kem_seed(&seed_same_d, 100, 200),
        Err(Error::InvalidKey)
    ));
    assert!(matches!(
        key.add_kem_seed(&[2u8; 64], 200, 200),
        Err(Error::InvalidKey)
    ));
    assert!(matches!(
        key.add_kem_seed(&[2u8; 64], 201, 200),
        Err(Error::InvalidKey)
    ));
    let k2 = key.add_kem_seed(&[2u8; 64], 150, 300).unwrap();
    assert_eq!(key.kem_key_count(), 2);
    assert_eq!(key.prune_expired(199), 0);
    assert_eq!(key.prune_expired(200), 1);
    assert_eq!(key.kem_key_count(), 1);
    assert!(!key.remove_kem_key(k1.kem_key_hash()).unwrap());
    assert!(key.remove_kem_key(k2.kem_key_hash()).unwrap());
    assert_eq!(key.kem_key_count(), 0);
}

#[test]
fn canonical_encodings() {
    fn check<T>(
        text: &str,
        min_raw: usize,
        max_raw: usize,
        parse: impl Fn(&[u8]) -> Result<T, Error>,
    ) {
        let decoded = decode_base64_variable(text.as_bytes(), min_raw, max_raw).unwrap();
        assert_eq!(
            decode_base64_variable(format!("{text}\n").as_bytes(), min_raw, max_raw).unwrap(),
            decoded
        );
        assert!(parse(format!("{text}\n").as_bytes()).is_ok());
        for suffix in ["=", " ", "\r\n", "\n\n"] {
            assert!(
                decode_base64_variable(format!("{text}{suffix}").as_bytes(), min_raw, max_raw)
                    .is_err()
            );
            assert!(parse(format!("{text}{suffix}").as_bytes()).is_err());
        }
        assert!(parse(format!("{text}A").as_bytes()).is_err());
        if decoded.len().is_multiple_of(3) {
            return;
        }
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut alias = text.as_bytes().to_vec();
        let last = alias.last_mut().unwrap();
        let i = alphabet.iter().position(|x| x == last).unwrap();
        *last = alphabet[i ^ 1];
        assert!(decode_base64_variable(&alias, min_raw, max_raw).is_err());
        assert!(parse(&alias).is_err());
    }
    check(
        KEYS.field("public"),
        PUB_MIN_SIZE,
        PUB_MAX_SIZE,
        PublicKeySet::decode,
    );
    check(
        KEYS.field("public_signing_only"),
        PUB_MIN_SIZE,
        PUB_MAX_SIZE,
        PublicKeySet::decode,
    );
}

#[test]
fn envelope_rejection() {
    let pw = Passphrase::new(KEYS.field("passphrase")).unwrap();
    let wrong = Passphrase::new("different").unwrap();
    let bytes = KEYS.bytes_vec("keyring_envelope");
    assert!(matches!(
        open_envelope(&bytes, &wrong),
        Err(Error::InvalidKey)
    ));
    for index in [
        MAGIC_RANGE.start,
        MAGIC_RANGE.end - 1,
        MEMORY_KIB.end - 1,
        ITERATIONS.end - 1,
        LANES.end - 1,
        SALT.start,
        KEY_COMMITMENT.start,
        KEY_COMMITMENT.end - 1,
        AD.end,
        bytes.len() - 1,
    ] {
        let mut mutated = bytes.clone();
        mutated[index] ^= 1;
        assert!(
            matches!(open_envelope(&mutated, &pw), Err(Error::InvalidKey)),
            "byte {index} should fail authentication"
        );
    }
    assert!(Passphrase::new("\u{feff}sample").is_err());
}
