use verified_garbage::{mldsa87::SigningKey87, mlkem1024::DecapsulationKey1024};

use super::{Identity, pkh_kem};
use crate::vectors::KEYS;

#[test]
fn key_vectors() {
    let mldsa_seed = KEYS.bytes::<32>("mldsa_seed");
    let sk = SigningKey87::from_seed(&mldsa_seed).unwrap();
    assert_eq!(sk.verifying_key().as_bytes(), &KEYS.bytes::<2592>("vk"));
    assert_eq!(
        Identity::from_verifying_key(sk.verifying_key()).as_bytes(),
        &KEYS.bytes::<64>("id")
    );
    assert_eq!(
        Identity::from(sk.verifying_key()),
        Identity::from_bytes(KEYS.bytes::<64>("id"))
    );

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
