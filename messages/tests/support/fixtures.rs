#![allow(dead_code)]

use std::{io::Cursor, sync::LazyLock};

use actual_trash_messages::{
    DecapsulationKey1024, EncapsulationKey1024, Identity, SigningKey87, VerifyingKey87,
    sign_indexed,
};
use verified_garbage::hashes::sha3::Shake256;

use super::keys::seeded_key;

pub fn payload(seed: u64, len: usize) -> Vec<u8> {
    let mut body = vec![0; len];
    Shake256::digest(&seed.to_le_bytes(), &mut body);
    body
}

pub struct TestKeys {
    pub signing: Vec<SigningKey87>,
    pub decapsulation: Vec<DecapsulationKey1024>,
    pub verifying: Vec<VerifyingKey87>,
    pub identities: Vec<Identity>,
    pub encapsulation: Vec<EncapsulationKey1024>,
}

pub fn test_keys() -> &'static TestKeys {
    static KEYS: LazyLock<TestKeys> = LazyLock::new(|| {
        let mut signing = Vec::with_capacity(10);
        let mut decapsulation = Vec::with_capacity(10);
        let mut verifying = Vec::with_capacity(10);
        let mut identities = Vec::with_capacity(10);
        let mut encapsulation = Vec::with_capacity(10);
        for i in 0..10u8 {
            let (sk, dk) = seeded_key(i);
            let vk = sk.verifying_key().clone();
            identities.push(Identity::from_verifying_key(&vk));
            verifying.push(vk);
            encapsulation.push(dk.encapsulation_key().clone());
            signing.push(sk);
            decapsulation.push(dk);
        }
        TestKeys {
            signing,
            decapsulation,
            verifying,
            identities,
            encapsulation,
        }
    });
    &KEYS
}

pub fn receiver_pairs() -> &'static [(Identity, &'static DecapsulationKey1024); 10] {
    static PAIRS: LazyLock<[(Identity, &'static DecapsulationKey1024); 10]> = LazyLock::new(|| {
        let keys = test_keys();
        std::array::from_fn(|i| (keys.identities[i], &keys.decapsulation[i]))
    });
    &PAIRS
}

pub fn recipient_pairs() -> &'static [(Identity, &'static EncapsulationKey1024); 10] {
    static PAIRS: LazyLock<[(Identity, &'static EncapsulationKey1024); 10]> = LazyLock::new(|| {
        let keys = test_keys();
        std::array::from_fn(|i| (keys.identities[i], &keys.encapsulation[i]))
    });
    &PAIRS
}

pub fn recipient_id(index: usize) -> (Identity, EncapsulationKey1024) {
    let keys = test_keys();
    (keys.identities[index], keys.encapsulation[index].clone())
}

#[allow(clippy::type_complexity)]
pub fn keys() -> (
    &'static SigningKey87,
    &'static [(Identity, &'static DecapsulationKey1024); 1],
    &'static [Identity; 1],
    &'static [(Identity, &'static EncapsulationKey1024); 1],
) {
    let keys = test_keys();
    (
        &keys.signing[1],
        receiver_pairs()[1..2].try_into().unwrap(),
        keys.identities[1..2].try_into().unwrap(),
        recipient_pairs()[1..2].try_into().unwrap(),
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

pub fn indexed(key: &SigningKey87, file: &[u8]) -> Vec<u8> {
    let mut signature = Vec::new();
    sign_indexed(key, file, Cursor::new(Vec::new()), &mut signature).unwrap();
    signature
}
