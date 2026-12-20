//! Payload transforms. V2 interleaves three independently keyed streams (§5.3).
use verified_garbage::{cipher::aes::AesCtr, hashes::sha512::Sha512, kdf::hkdf::Hkdf};
use zeroize::Zeroizing;

use crate::{SEGMENT_SIZE, keys::hkdf_expand, layout::NODE_SIZE};

pub(crate) struct Dem(Hkdf<Sha512>);

const LEAF: &[u8] = b"actual-trash-v2 leaf-segment";
const NODE: &[u8] = b"actual-trash-v2 node-segment";
const PADDING: &[u8] = b"actual-trash-v2 padding-segment";
const NODES_PER_SEGMENT: u64 = (SEGMENT_SIZE / NODE_SIZE) as u64;

impl Dem {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self(Hkdf::new(None, key))
    }

    fn key(&self, label: &[u8], segment: u64) -> Zeroizing<[u8; 32]> {
        let mut info = [0; PADDING.len() + 8];
        let info = &mut info[..label.len() + 8];
        info[..label.len()].copy_from_slice(label);
        info[label.len()..].copy_from_slice(&segment.to_be_bytes());
        hkdf_expand(&self.0, info)
    }

    fn apply(&self, label: &[u8], segment: u64, counter: u128, bytes: &mut [u8]) {
        debug_assert!((1..=SEGMENT_SIZE).contains(&bytes.len()));
        let key = self.key(label, segment);
        AesCtr::new(&*key, &counter.to_be_bytes())
            .unwrap()
            .apply_keystream_final(bytes);
    }

    pub(crate) fn leaf(&self, i: u64, bytes: &mut [u8]) {
        self.apply(LEAF, i, 0, bytes);
    }

    pub(crate) fn node(&self, j: u64, bytes: &mut [u8; NODE_SIZE]) {
        let counter = u128::from(j % NODES_PER_SEGMENT) * (NODE_SIZE / 16) as u128;
        self.apply(NODE, j / NODES_PER_SEGMENT, counter, bytes);
    }

    pub(crate) fn padding(&self, b: u64, bytes: &mut [u8]) {
        self.apply(PADDING, b, 0, bytes);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::DEM;

    #[test]
    fn independent_streams() {
        let dem = Dem::new(&DEM.bytes("k"));
        for (name, label, segments) in [
            ("leaf", LEAF, &[0, 1, (1 << 28) - 1][..]),
            ("node", NODE, &[0, 1][..]),
            ("padding", PADDING, &[0, 1][..]),
        ] {
            for &b in segments {
                let field = format!("{name}_{b}");
                assert_eq!(*dem.key(label, b), DEM.bytes(&format!("{field}_key")));
                let mut bytes = vec![0; SEGMENT_SIZE];
                match label {
                    LEAF => dem.leaf(b, &mut bytes),
                    NODE => {
                        let nodes = bytes.as_chunks_mut::<NODE_SIZE>().0;
                        dem.node(b * NODES_PER_SEGMENT, nodes.first_mut().unwrap());
                        dem.node((b + 1) * NODES_PER_SEGMENT - 1, nodes.last_mut().unwrap());
                    }
                    _ => dem.padding(b, &mut bytes),
                }
                assert_eq!(bytes[..33], DEM.bytes::<33>(&format!("{field}_first")));
                assert_eq!(
                    bytes[SEGMENT_SIZE - 128..],
                    DEM.bytes::<128>(&format!("{field}_last"))
                );
            }
        }
    }
}
