use verified_garbage::{mlkem1024::DecapsulationKey1024, slhdsa_shake_256s::SigningKey256s};

use super::pkh_kem;
use crate::vectors::KEYS;

#[test]
fn key_vectors() {
    let slh_seed = KEYS.bytes::<96>("slh_seed");
    let sk = SigningKey256s::from_seed(&slh_seed);
    assert_eq!(sk.as_bytes(), &KEYS.bytes::<128>("sk"));
    assert_eq!(sk.verifying_key().as_bytes(), &KEYS.bytes::<64>("vk"));

    let dk0 = DecapsulationKey1024::from_seed(&KEYS.bytes::<64>("kem_seed_0")).unwrap();
    let dk1 = DecapsulationKey1024::from_seed(&KEYS.bytes::<64>("kem_seed_1")).unwrap();
    assert_eq!(
        dk0.encapsulation_key().as_bytes(),
        &KEYS.bytes::<1568>("ek_0")
    );
    assert_eq!(
        pkh_kem(dk0.encapsulation_key()),
        KEYS.bytes::<64>("pkh_kem_0")
    );
    assert_eq!(
        dk1.encapsulation_key().as_bytes(),
        &KEYS.bytes::<1568>("ek_1")
    );
    assert_eq!(
        pkh_kem(dk1.encapsulation_key()),
        KEYS.bytes::<64>("pkh_kem_1")
    );
}
