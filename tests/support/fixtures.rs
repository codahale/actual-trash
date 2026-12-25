#![allow(dead_code)]

use std::{
    io::Cursor,
    sync::{LazyLock, OnceLock},
};

use actual_trash::{Identity, PublicKeySet, Recipient, SecretKey};
use verified_garbage::hashes::sha3::Shake256;

use super::keys::{first_recipient, seeded_key};

pub fn payload(seed: u64, len: usize) -> Vec<u8> {
    let mut body = vec![0; len];
    Shake256::digest(&seed.to_le_bytes(), &mut body);
    body
}

pub struct KeyRing {
    pub secret: [SecretKey; 10],
    pub identities: [Identity; 10],
    pub recipients: [Recipient; 10],
}

pub fn key_ring() -> &'static KeyRing {
    static RING: LazyLock<KeyRing> = LazyLock::new(|| {
        let secret = std::array::from_fn(|i| seeded_key(i as u8));
        let identities = secret.each_ref().map(SecretKey::identity);
        let recipients = secret.each_ref().map(first_recipient);
        KeyRing {
            secret,
            identities,
            recipients,
        }
    });
    &RING
}

pub fn pub_set(index: usize) -> &'static PublicKeySet {
    static SETS: [OnceLock<PublicKeySet>; 10] = [const { OnceLock::new() }; 10];
    SETS[index].get_or_init(|| key_ring().secret[index].public_key_set().unwrap())
}

pub fn keys() -> (
    &'static [SecretKey; 1],
    &'static [Identity; 1],
    &'static [Recipient; 1],
) {
    let ring = key_ring();
    (
        ring.secret[1..2].try_into().unwrap(),
        ring.identities[1..2].try_into().unwrap(),
        ring.recipients[1..2].try_into().unwrap(),
    )
}

pub fn pools() -> &'static (rayon::ThreadPool, rayon::ThreadPool) {
    static POOLS: LazyLock<(rayon::ThreadPool, rayon::ThreadPool)> = LazyLock::new(|| {
        let make = |n| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(n)
                .build()
                .unwrap()
        };
        (make(1), make(4))
    });
    &POOLS
}

pub fn indexed(key: &SecretKey, file: &[u8]) -> Vec<u8> {
    let mut signature = Vec::new();
    key.sign_indexed(file, Cursor::new(Vec::new()), &mut signature)
        .unwrap();
    signature
}
