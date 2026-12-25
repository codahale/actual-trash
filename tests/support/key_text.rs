#![allow(dead_code)]

use std::sync::LazyLock;

use actual_trash::{Error, PublicKeySet, SecretKey};

use super::fixtures::pub_set;

pub fn key_text_fixture() -> (&'static PublicKeySet, &'static str, &'static str) {
    static FIXTURE: LazyLock<(String, String)> = LazyLock::new(|| {
        let encoded = pub_set(1).encode();
        let signing_only = SecretKey::from_slh_seed(&[9; 96])
            .public_key_set()
            .unwrap()
            .encode();
        assert_eq!(encoded.len(), 41_923);
        assert_eq!(signing_only.len(), PublicKeySet::MIN_ENCODED_LEN);
        (encoded, signing_only)
    });
    let (encoded, signing_only) = &*FIXTURE;
    (pub_set(1), encoded.as_str(), signing_only.as_str())
}

pub fn check_key_text(drop: usize, suffix: &[u8], replace: Option<(usize, u8)>) {
    let (public, encoded, _) = key_text_fixture();
    let mut pk_bytes = encoded.as_bytes()[..encoded.len().saturating_sub(drop)].to_vec();
    if let Some((position, byte)) = replace
        && !pk_bytes.is_empty()
    {
        let at = position % pk_bytes.len();
        pk_bytes[at] = byte;
    }
    pk_bytes.extend_from_slice(suffix);
    let pk = PublicKeySet::decode(&pk_bytes);
    let unchanged_pk = pk_bytes == encoded.as_bytes()
        || (pk_bytes.len() == encoded.len() + 1
            && pk_bytes.starts_with(encoded.as_bytes())
            && pk_bytes.ends_with(b"\n"));

    if unchanged_pk {
        assert_eq!(pk.unwrap(), *public);
    } else {
        assert!(matches!(pk, Err(Error::InvalidKey)));
    }
}
