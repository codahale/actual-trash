//! Internal payload transform (§5.2). Authentication belongs to signcryption.
use rayon::prelude::*;
use verified_garbage::{cipher::aes::AesCtr, hashes::sha512::Sha512, kdf::hkdf::Hkdf};
use zeroize::Zeroizing;

use crate::{MAX_PAYLOAD_LEN, SEGMENT_SIZE};

pub(crate) struct Dem(Hkdf<Sha512>);

impl Dem {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self(Hkdf::new(None, key))
    }

    pub(crate) fn segment_key(&self, index: u64) -> Zeroizing<[u8; 32]> {
        const LABEL: &[u8] = b"actual-trash-v1 segment";
        let mut info = [0; LABEL.len() + 8];
        info[..LABEL.len()].copy_from_slice(LABEL);
        info[LABEL.len()..].copy_from_slice(&index.to_be_bytes());
        let mut key = Zeroizing::new([0; 32]);
        self.0.expand(&info, &mut *key).unwrap();
        key
    }

    pub(crate) fn apply_segment(&self, index: u64, segment: &mut [u8]) {
        debug_assert!(index < MAX_PAYLOAD_LEN / SEGMENT_SIZE as u64);
        debug_assert!((1..=SEGMENT_SIZE).contains(&segment.len()));
        let key = self.segment_key(index);
        AesCtr::new(&*key, &[0; 16])
            .unwrap()
            .apply_keystream_final(segment);
    }

    pub(crate) fn apply_batch(&self, base: u64, bytes: &mut [u8]) {
        bytes
            .par_chunks_mut(SEGMENT_SIZE)
            .enumerate()
            .for_each(|(i, segment)| self.apply_segment(base + i as u64, segment));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::{DEM, contents};

    #[test]
    fn reference_ciphertext() {
        let dem = Dem::new(&DEM.bytes("k"));
        for (i, name) in [(0, "k_0"), (1, "k_1"), ((1 << 28) - 1, "k_last")] {
            assert_eq!(*dem.segment_key(i), DEM.bytes(name));
        }
        let mut data = contents(SEGMENT_SIZE + 33);
        dem.apply_batch(0, &mut data);
        assert_eq!(&data[..33], &DEM.bytes::<33>("first"));
        assert_eq!(&data[SEGMENT_SIZE..], &DEM.bytes::<33>("second"));
        assert_eq!(Sha512::digest(&data), DEM.bytes("ciphertext_sha512"));
        dem.apply_batch(0, &mut data);
        assert_eq!(data, contents(data.len()));
    }

    #[test]
    fn block_and_segment_boundaries() {
        let dem = Dem::new(&DEM.bytes("k"));
        let mut expected = contents(SEGMENT_SIZE + 33);
        dem.apply_batch(0, &mut expected);
        for n in [
            0,
            1,
            15,
            16,
            17,
            31,
            32,
            33,
            SEGMENT_SIZE - 1,
            SEGMENT_SIZE,
            SEGMENT_SIZE + 1,
        ] {
            let mut bytes = contents(n);
            dem.apply_batch(0, &mut bytes);
            assert_eq!(bytes, &expected[..n]);
        }
        dem.apply_segment((1 << 28) - 1, &mut [0]);
    }
}
