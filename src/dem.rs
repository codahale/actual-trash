//! Internal payload transform (§5.2). Authentication belongs to signcryption.
use verified_garbage::{cipher::aes::AesCtr, hashes::sha512::Sha512, kdf::hkdf::Hkdf};
use zeroize::Zeroizing;

use crate::{Error, SEGMENT_SIZE};

pub(crate) const MAX_LENGTH: u64 = 1 << 48;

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

    pub(crate) fn apply_segment(&self, index: u64, segment: &mut [u8]) -> Result<(), Error> {
        if index >= MAX_LENGTH / SEGMENT_SIZE as u64 || !(1..=SEGMENT_SIZE).contains(&segment.len())
        {
            return Err(Error::InvalidLength);
        }
        let key = self.segment_key(index);
        AesCtr::new(&*key, &[0; 16])
            .unwrap()
            .apply_keystream_final(segment);
        Ok(())
    }

    #[cfg(test)]
    fn apply(&self, body: &mut [u8]) -> Result<(), Error> {
        if body.len() as u64 > MAX_LENGTH {
            return Err(Error::InvalidLength);
        }
        for (index, segment) in body.chunks_mut(SEGMENT_SIZE).enumerate() {
            self.apply_segment(index as u64, segment)?;
        }
        Ok(())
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
        dem.apply(&mut data).unwrap();
        assert_eq!(&data[..33], &DEM.bytes::<33>("first"));
        assert_eq!(&data[SEGMENT_SIZE..], &DEM.bytes::<33>("second"));
        assert_eq!(Sha512::digest(&data), DEM.bytes("ciphertext_sha512"));
        dem.apply(&mut data).unwrap();
        assert_eq!(data, contents(data.len()));
    }

    #[test]
    fn block_and_segment_boundaries() {
        let dem = Dem::new(&DEM.bytes("k"));
        let mut expected = contents(SEGMENT_SIZE + 33);
        dem.apply(&mut expected).unwrap();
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
            dem.apply(&mut bytes).unwrap();
            assert_eq!(bytes, &expected[..n]);
        }
        assert!(dem.apply_segment(0, &mut []).is_err());
        assert!(dem.apply_segment(0, &mut expected).is_err());
        assert!(dem.apply_segment((1 << 28) - 1, &mut [0]).is_ok());
        assert!(dem.apply_segment(1 << 28, &mut [0]).is_err());
    }
}
