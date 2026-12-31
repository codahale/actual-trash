//! Independent checkpoint certificates in fingerprint order.
use super::{CLIENT, EVENTS, vector::Vector};
use actual_trash_keys::{
    Event, VerifyingKey87,
    certificate::{Body, Pins},
    directory::Directory,
};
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

pub fn history() -> Vec<Vec<u8>> {
    let reduction = Vector(include_str!("../../../vectors/reduction.txt"));
    reduction
        .field("competing")
        .split_whitespace()
        .map(|name| EVENTS.bytes_vec(name))
        .chain([CLIENT.bytes_vec("peer_publish")])
        .collect()
}

pub fn expected(n: usize) -> Body {
    Body::parse(&DATA.bytes_vec(&format!("body_{n}"))).unwrap()
}

pub fn validation_data(tree: &Directory, events: &[Vec<u8>]) -> Vec<u8> {
    let mut ids: Vec<_> = events
        .iter()
        .map(|raw| Event::parse(raw).unwrap().identity())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    let mut data = events.concat();
    data.extend(tree.witness_proof(&ids).unwrap());
    data
}
