//! Independent checkpoint certificates in fingerprint order.
use super::vector::Vector;
use actual_trash_keys::{VerifyingKey87, certificate::Pins};
use std::sync::LazyLock;

pub const DATA: Vector = Vector(include_str!("../../../vectors/certificates.txt"));
pub static LOG: LazyLock<VerifyingKey87> =
    LazyLock::new(|| VerifyingKey87::from_bytes(&DATA.bytes("log_vk")));
pub static KEYS: LazyLock<[VerifyingKey87; 4]> = LazyLock::new(|| {
    std::array::from_fn(|i| VerifyingKey87::from_bytes(&DATA.bytes(&format!("w{i}_vk"))))
});

pub fn pins() -> Pins<'static> {
    Pins::new(&LOG, KEYS.iter().rev(), 3, 1).unwrap()
}
