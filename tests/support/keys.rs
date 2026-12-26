#![allow(dead_code)]

use actual_trash::{DecapsulationKey1024, SigningKey256s};

pub fn seeded_key_with_seeds(
    slh_seed: &[u8; 96],
    kem_seed: &[u8; 64],
) -> (SigningKey256s, DecapsulationKey1024) {
    (
        SigningKey256s::from_seed(slh_seed),
        DecapsulationKey1024::from_seed(kem_seed).unwrap(),
    )
}

pub fn seeded_key(id: u8) -> (SigningKey256s, DecapsulationKey1024) {
    seeded_key_with_seeds(&[id; 96], &[id.wrapping_add(1); 64])
}
