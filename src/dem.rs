//! Subkey derivation and AES-256-CTR transforms for chunks, padding and trailer (§5.3).
use verified_garbage::{cipher::aes::AesCtr, hashes::sha512::Sha512, kdf::hkdf::Hkdf};
use zeroize::Zeroizing;

use crate::{CHUNK_SIZE, keys::hkdf_expand};

pub(crate) struct Dem(Hkdf<Sha512>);

const CHUNK_LABEL: &[u8] = b"actual-trash-v1 kdf:chunk";
const PADDING_LABEL: &[u8] = b"actual-trash-v1 kdf:padding";
const TRAILER_LABEL: &[u8] = b"actual-trash-v1 kdf:trailer";

impl Dem {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self(Hkdf::new(None, key))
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

    pub(crate) fn apply_chunk(&self, i: u64, bytes: &mut [u8]) {
        if bytes.is_empty() {
            return;
        }
        debug_assert!(bytes.len() <= CHUNK_SIZE);
        let (_, body_key) = self.chunk_keys(i);
        AesCtr::new(&*body_key, &[0; 16])
            .unwrap()
            .apply_keystream_final(bytes);
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn apply_chunk_at(&self, i: u64, start_in_chunk: usize, bytes: &mut [u8]) {
        if bytes.is_empty() {
            return;
        }
        debug_assert!(start_in_chunk + bytes.len() <= CHUNK_SIZE);
        let (_, body_key) = self.chunk_keys(i);
        let block = (start_in_chunk / 16) as u128;
        let skip = start_in_chunk % 16;
        if skip == 0 {
            AesCtr::new(&*body_key, &block.to_be_bytes())
                .unwrap()
                .apply_keystream_final(bytes);
            return;
        }
        let head = (16 - skip).min(bytes.len());
        let mut scratch = Zeroizing::new([0u8; 16]);
        scratch[skip..skip + head].copy_from_slice(&bytes[..head]);
        AesCtr::new(&*body_key, &block.to_be_bytes())
            .unwrap()
            .apply_keystream_final(&mut *scratch);
        bytes[..head].copy_from_slice(&scratch[skip..skip + head]);
        if head < bytes.len() {
            AesCtr::new(&*body_key, &(block + 1).to_be_bytes())
                .unwrap()
                .apply_keystream_final(&mut bytes[head..]);
        }
    }

    pub(crate) fn padding_block(&self, b: u64, counter: u128, bytes: &mut [u8]) {
        debug_assert!(!bytes.is_empty() && bytes.len() <= CHUNK_SIZE);
        let key = self.padding_key(b);
        AesCtr::new(&*key, &counter.to_be_bytes())
            .unwrap()
            .apply_keystream_final(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::DEM;

    #[test]
    fn independent_streams() {
        let dem = Dem::new(&DEM.bytes("k"));
        let last_offset = CHUNK_SIZE - 128;
        let last_counter = (last_offset / 16) as u128;

        for i in [0u64, 1, (1 << 24) - 1] {
            let (hdr_key, body_key) = dem.chunk_keys(i);
            assert_eq!(*hdr_key, DEM.bytes(&format!("chunk_{i}_hdr_key")));
            assert_eq!(*body_key, DEM.bytes(&format!("chunk_{i}_body_key")));

            let mut first = [0u8; 33];
            dem.apply_chunk(i, &mut first);
            assert_eq!(first, DEM.bytes::<33>(&format!("chunk_{i}_first")));

            let mut last = [0u8; 128];
            dem.apply_chunk_at(i, last_offset, &mut last);
            assert_eq!(last, DEM.bytes::<128>(&format!("chunk_{i}_last")));

            // Verify unaligned sub-block offset agrees with full keystream.
            let mut slice = [0u8; 20];
            dem.apply_chunk_at(i, 13, &mut slice);
            assert_eq!(slice, first[13..33]);
        }

        for b in [0u64, 1, (1 << 25) - 1] {
            assert_eq!(*dem.padding_key(b), DEM.bytes(&format!("padding_{b}_key")));
            let mut first = [0u8; 33];
            dem.padding_block(b, 0, &mut first);
            assert_eq!(first, DEM.bytes::<33>(&format!("padding_{b}_first")));

            let mut last = [0u8; 128];
            dem.padding_block(b, last_counter, &mut last);
            assert_eq!(last, DEM.bytes::<128>(&format!("padding_{b}_last")));
        }

        assert_eq!(*dem.trailer_key(), DEM.bytes("trailer_key"));
    }
}
