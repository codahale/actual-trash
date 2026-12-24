#![allow(dead_code)]

use actual_trash::{Recipient, SecretKey};

pub const NOW: u64 = 1_750_000_000;
pub const EXP: u64 = NOW + 365 * 86_400;

pub fn seeded_key_with_seeds(slh_seed: &[u8; 96], kem_seed: &[u8; 64]) -> SecretKey {
    let mut key = SecretKey::from_slh_seed(slh_seed);
    key.add_kem_seed(kem_seed, NOW, EXP).unwrap();
    key
}

pub fn seeded_key(id: u8) -> SecretKey {
    seeded_key_with_seeds(&[id; 96], &[id.wrapping_add(1); 64])
}

pub fn first_recipient(key: &SecretKey) -> Recipient {
    key.active_recipients(NOW).unwrap().pop().unwrap()
}
