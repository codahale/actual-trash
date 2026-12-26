#![allow(dead_code)]

use std::{io::Cursor, sync::LazyLock};

use actual_trash::{
    DecapsulationKey1024, EncapsulationKey1024, SigningKey256s, VerifyingKey256s, sign_indexed,
};
use verified_garbage::hashes::sha3::Shake256;

use super::keys::seeded_key;

pub fn payload(seed: u64, len: usize) -> Vec<u8> {
    let mut body = vec![0; len];
    Shake256::digest(&seed.to_le_bytes(), &mut body);
    body
}

pub struct TestKeys {
    pub signing: Vec<SigningKey256s>,
    pub decapsulation: Vec<DecapsulationKey1024>,
    pub verifying: Vec<VerifyingKey256s>,
    pub encapsulation: Vec<EncapsulationKey1024>,
}

pub fn test_keys() -> &'static TestKeys {
    static KEYS: LazyLock<TestKeys> = LazyLock::new(|| {
        let mut signing = Vec::with_capacity(10);
        let mut decapsulation = Vec::with_capacity(10);
        let mut verifying = Vec::with_capacity(10);
        let mut encapsulation = Vec::with_capacity(10);
        for i in 0..10u8 {
            let (sk, dk) = seeded_key(i);
            verifying.push(sk.verifying_key().clone());
            encapsulation.push(dk.encapsulation_key().clone());
            signing.push(sk);
            decapsulation.push(dk);
        }
        TestKeys {
            signing,
            decapsulation,
            verifying,
            encapsulation,
        }
    });
    &KEYS
}

pub fn receiver_pairs() -> &'static [(&'static VerifyingKey256s, &'static DecapsulationKey1024); 10]
{
    static PAIRS: LazyLock<[(&'static VerifyingKey256s, &'static DecapsulationKey1024); 10]> =
        LazyLock::new(|| {
            let keys = test_keys();
            std::array::from_fn(|i| (&keys.verifying[i], &keys.decapsulation[i]))
        });
    &PAIRS
}

pub fn recipient_pairs() -> &'static [(&'static VerifyingKey256s, &'static EncapsulationKey1024); 10]
{
    static PAIRS: LazyLock<[(&'static VerifyingKey256s, &'static EncapsulationKey1024); 10]> =
        LazyLock::new(|| {
            let keys = test_keys();
            std::array::from_fn(|i| (&keys.verifying[i], &keys.encapsulation[i]))
        });
    &PAIRS
}

pub fn recipient_id(index: usize) -> (VerifyingKey256s, EncapsulationKey1024) {
    let keys = test_keys();
    (
        keys.verifying[index].clone(),
        keys.encapsulation[index].clone(),
    )
}

#[allow(clippy::type_complexity)]
pub fn keys() -> (
    &'static SigningKey256s,
    &'static [(&'static VerifyingKey256s, &'static DecapsulationKey1024); 1],
    &'static [VerifyingKey256s; 1],
    &'static [(&'static VerifyingKey256s, &'static EncapsulationKey1024); 1],
) {
    let keys = test_keys();
    (
        &keys.signing[1],
        receiver_pairs()[1..2].try_into().unwrap(),
        keys.verifying[1..2].try_into().unwrap(),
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

pub fn indexed(key: &SigningKey256s, file: &[u8]) -> Vec<u8> {
    let mut signature = Vec::new();
    sign_indexed(key, file, Cursor::new(Vec::new()), &mut signature).unwrap();
    signature
}
