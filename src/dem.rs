//! Subkey derivation and AES-256-CTR transforms for subtree certs, chunks, padding, and trailer (§5.3).
use verified_garbage::{cipher::aes::AesCtr, hashes::sha512::Sha512, kdf::hkdf::Hkdf};
use zeroize::Zeroizing;

use crate::{CHUNK_SIZE, keys::hkdf_expand};

pub(crate) struct Dem(Hkdf<Sha512>);

const SUBTREE_LABEL: &[u8] = b"actual-trash-v1 kdf:subtree";
const CHUNK_LABEL: &[u8] = b"actual-trash-v1 kdf:chunk";
const PADDING_LABEL: &[u8] = b"actual-trash-v1 kdf:padding";
const TRAILER_LABEL: &[u8] = b"actual-trash-v1 kdf:trailer";

impl Dem {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self(Hkdf::new(None, key))
    }

    pub(crate) fn subtree_cert_key(&self, layer: u8, tree: u32) -> Zeroizing<[u8; 32]> {
        let mut info = [0; SUBTREE_LABEL.len() + 1 + 4];
        info[..SUBTREE_LABEL.len()].copy_from_slice(SUBTREE_LABEL);
        info[SUBTREE_LABEL.len()] = layer;
        info[SUBTREE_LABEL.len() + 1..].copy_from_slice(&tree.to_be_bytes());
        hkdf_expand(&self.0, &info)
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

    pub(crate) fn padding_key(&self, b: u64) -> Zeroizing<[u8; 32]> {
        let mut info = [0; PADDING_LABEL.len() + 8];
        info[..PADDING_LABEL.len()].copy_from_slice(PADDING_LABEL);
        info[PADDING_LABEL.len()..].copy_from_slice(&b.to_be_bytes());
        hkdf_expand(&self.0, &info)
    }

    pub(crate) fn trailer_key(&self) -> Zeroizing<[u8; 32]> {
        hkdf_expand(&self.0, TRAILER_LABEL)
    }

    #[cfg(test)]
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

    pub(crate) fn padding_stream(&self, b: u64) -> AesCtr {
        let key = self.padding_key(b);
        AesCtr::new(&*key, &[0; 16]).unwrap()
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

        for (layer, tree) in [
            (1u8, 0u32),
            (1, 63),
            (2, 0),
            (2, 4_095),
            (3, 0),
            (3, 1),
            (3, 262_143),
        ] {
            assert_eq!(
                *dem.subtree_cert_key(layer, tree),
                DEM.bytes(&format!("subtree_{layer}_{tree}_key"))
            );
        }

        for i in [0u64, 1, (1 << 24) - 1] {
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

        for b in [0u64, 1, (1 << 18) - 1] {
            let key = dem.padding_key(b);
            assert_eq!(*key, DEM.bytes(&format!("padding_{b}_key")));
            let mut first = [0u8; 33];
            dem.padding_stream(b).apply_keystream_final(&mut first);
            assert_eq!(first, DEM.bytes::<33>(&format!("padding_{b}_first")));

            let mut last = [0u8; 128];
            AesCtr::new(&*key, &last_counter.to_be_bytes())
                .unwrap()
                .apply_keystream_final(&mut last);
            assert_eq!(last, DEM.bytes::<128>(&format!("padding_{b}_last")));
        }

        assert_eq!(*dem.trailer_key(), DEM.bytes("trailer_key"));
    }
}
