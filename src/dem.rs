//! Subkey derivation and AES-256-CTR transforms for chunks, inline tree nodes,
//! and trailer (§5.3).
use verified_garbage::{cipher::aes::AesCtr, hashes::sha512::Sha512, kdf::hkdf::Hkdf};
use zeroize::Zeroizing;

use crate::{
    CHUNK_SIZE,
    digest::Hash,
    keys::{hkdf_expand, hkdf_extract},
    layout::TREE_SEGMENT_NODES,
};

pub(crate) struct Dem(Hkdf<Sha512>);

const CHUNK_LABEL: &[u8] = b"actual-trash-v1 kdf:chunk";
const TREE_LABEL: &[u8] = b"actual-trash-v1 kdf:tree";
const TRAILER_LABEL: &[u8] = b"actual-trash-v1 kdf:trailer";

impl Dem {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self(hkdf_extract(key))
    }

    pub(crate) fn chunk_keys(&self, i: u64) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        let mut info = [0; CHUNK_LABEL.len() + 8];
        info[..CHUNK_LABEL.len()].copy_from_slice(CHUNK_LABEL);
        info[CHUNK_LABEL.len()..].copy_from_slice(&i.to_be_bytes());
        let material = hkdf_expand::<64>(&self.0, &info);
        (
            Zeroizing::new(material[..32].try_into().unwrap()),
            Zeroizing::new(material[32..].try_into().unwrap()),
        )
    }

    pub(crate) fn tree_key(&self, seg: u64) -> Zeroizing<[u8; 32]> {
        let mut info = [0; TREE_LABEL.len() + 8];
        info[..TREE_LABEL.len()].copy_from_slice(TREE_LABEL);
        info[TREE_LABEL.len()..].copy_from_slice(&seg.to_be_bytes());
        hkdf_expand(&self.0, &info)
    }

    pub(crate) fn trailer_key(&self) -> Zeroizing<[u8; 32]> {
        hkdf_expand(&self.0, TRAILER_LABEL)
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn apply_chunk(&self, i: u64, bytes: &mut [u8]) {
        if bytes.is_empty() {
            return;
        }
        let (_, body_key) = self.chunk_keys(i);
        Self::apply_chunk_with_key(&body_key, bytes);
    }

    pub(crate) fn apply_chunk_with_key(body_key: &[u8; 32], bytes: &mut [u8]) {
        if bytes.is_empty() {
            return;
        }
        debug_assert!(bytes.len() <= CHUNK_SIZE);
        AesCtr::new(body_key, &[0; 16])
            .unwrap()
            .apply_keystream_final(bytes);
    }
}

/// Caches the most recently derived segmented tree-node CTR key (`seg = node_idx >> 13`)
/// so files up to 8 GiB derive `tree_key(0)` only once (§5.3).
pub(crate) struct TreeCipher {
    cached_seg: Option<u64>,
    cached_key: Zeroizing<[u8; 32]>,
}

impl Default for TreeCipher {
    fn default() -> Self {
        Self {
            cached_seg: None,
            cached_key: Zeroizing::new([0; 32]),
        }
    }
}

impl TreeCipher {
    pub(crate) fn apply_node(&mut self, dem: &Dem, node_idx: u64, pair: &mut [Hash; 2]) {
        let seg = node_idx / TREE_SEGMENT_NODES;
        if self.cached_seg != Some(seg) {
            self.cached_key = dem.tree_key(seg);
            self.cached_seg = Some(seg);
        }
        let ctr = u128::from((node_idx % TREE_SEGMENT_NODES) * 8);
        AesCtr::new(&*self.cached_key, &ctr.to_be_bytes())
            .unwrap()
            .apply_keystream_final(pair.as_flattened_mut());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::DEM;

    #[test]
    fn independent_streams() {
        let dem = Dem::new(&DEM.bytes("k"));
        let last_counter = ((CHUNK_SIZE - 128) / 16) as u128;

        for i in [0u64, 1, (1 << 28) - 1] {
            let (hdr_key, body_key) = dem.chunk_keys(i);
            assert_eq!(*hdr_key, DEM.bytes(&format!("chunk_{i}_hdr_key")));
            assert_eq!(*body_key, DEM.bytes(&format!("chunk_{i}_body_key")));

            let mut first = [0u8; 33];
            dem.apply_chunk(i, &mut first);
            assert_eq!(first, DEM.bytes::<33>(&format!("chunk_{i}_first")));

            let mut last = [0u8; 128];
            AesCtr::new(&*body_key, &last_counter.to_be_bytes())
                .unwrap()
                .apply_keystream_final(&mut last);
            assert_eq!(last, DEM.bytes::<128>(&format!("chunk_{i}_last")));
        }

        let mut tree_cipher = TreeCipher::default();
        for seg in [0u64, 1, (1 << 15) - 1] {
            assert_eq!(*dem.tree_key(seg), DEM.bytes(&format!("tree_{seg}_key")));
            let first_idx = seg * TREE_SEGMENT_NODES;
            let last_idx = first_idx + TREE_SEGMENT_NODES - 1;
            let mut first_node = [[0u8; 64]; 2];
            tree_cipher.apply_node(&dem, first_idx, &mut first_node);
            assert_eq!(
                first_node.as_flattened(),
                &DEM.bytes::<128>(&format!("tree_{seg}_first_node"))
            );
            let mut last_node = [[0u8; 64]; 2];
            tree_cipher.apply_node(&dem, last_idx, &mut last_node);
            assert_eq!(
                last_node.as_flattened(),
                &DEM.bytes::<128>(&format!("tree_{seg}_last_node"))
            );
        }

        assert_eq!(*dem.trailer_key(), DEM.bytes("trailer_key"));
    }
}
