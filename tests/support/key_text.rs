#![allow(dead_code)]

use std::sync::LazyLock;

use actual_trash::{Argon2Params, Error, Passphrase, PublicKeySet, SecretKey};

use super::fixtures::{key_ring, pub_set};

pub fn key_text_fixture() -> (
    &'static PublicKeySet,
    &'static Passphrase,
    &'static str,
    &'static str,
    &'static str,
) {
    static FIXTURE: LazyLock<(Passphrase, String, String, String)> = LazyLock::new(|| {
        let ring = key_ring();
        let password = Passphrase::new("test").unwrap();
        let params = Argon2Params::new(32_768, 2, 1).unwrap();
        let stored = ring.secret[1]
            .encrypt_with_params(&password, params)
            .unwrap();
        let signing_only = SecretKey::from_slh_seed(&[9; 96])
            .encrypt_with_params(&password, params)
            .unwrap();
        let encoded = pub_set(1).encode();
        assert_eq!(encoded.len(), 41_923);
        assert_eq!(stored.len(), 424);
        assert_eq!(signing_only.len(), SecretKey::MIN_ENCRYPTED_LEN);
        (password, encoded, stored, signing_only)
    });
    let (password, encoded, stored, signing_only) = &*FIXTURE;
    (
        pub_set(1),
        password,
        encoded.as_str(),
        stored.as_str(),
        signing_only.as_str(),
    )
}

pub fn check_key_text(drop: usize, suffix: &[u8], replace: Option<(usize, u8)>) {
    let (public, password, encoded, stored, _) = key_text_fixture();
    let edit = |text: &str| {
        let mut bytes = text.as_bytes()[..text.len().saturating_sub(drop)].to_vec();
        if let Some((position, byte)) = replace
            && !bytes.is_empty()
        {
            let at = position % bytes.len();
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
