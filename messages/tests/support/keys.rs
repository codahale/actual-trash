#![allow(dead_code)]

use actual_trash_messages::{DecapsulationKey1024, SigningKey87};

pub fn seeded_key_with_seeds(
    mldsa_seed: &[u8; 32],
    kem_seed: &[u8; 64],
) -> (SigningKey87, DecapsulationKey1024) {
    (
        SigningKey87::from_seed(mldsa_seed).unwrap(),
        DecapsulationKey1024::from_seed(kem_seed).unwrap(),
    )
}

pub fn seeded_key(id: u8) -> (SigningKey87, DecapsulationKey1024) {
    seeded_key_with_seeds(&[id; 32], &[id.wrapping_add(1); 64])
}
