//! Detached signatures (§6.3–6.4).
use std::io::Read;

use verified_garbage::{error::MlDsaError, mldsa87::VerifyingKey87};

use crate::{Error, PublicKey, SecretKey, digest::digest};

/// The exact length of a detached signature in bytes.
pub const SIGNATURE_SIZE: usize = VerifyingKey87::SIGNATURE_SIZE;

fn context(pk_hash: &[u8; 64]) -> [u8; 92] {
    let label = b"actual-trash-v1 detached-sig";
    let mut ctx = [0; 92];
    ctx[..label.len()].copy_from_slice(label);
    ctx[label.len()..].copy_from_slice(pk_hash);
    ctx
}

impl SecretKey {
    /// Sign the complete file with hedged ML-DSA-87.
    ///
    /// # Errors
    /// Returns [`Error::Io`] on read failure, [`Error::InvalidLength`] if the
    /// byte count exceeds `u64`, or [`Error::Randomness`] or [`Error::Cryptography`]
    /// if signing fails.
    pub fn sign(&self, file: impl Read) -> Result<[u8; SIGNATURE_SIZE], Error> {
        let d = digest(b"", file)?;
        self.sk()
            .sign(&d, &context(self.public_key_hash()))
            .map_err(|err| match err {
                MlDsaError::Randomness => Error::Randomness,
                _ => Error::Cryptography,
            })
    }
}

/// Read the file once and return the first acceptable key that verifies it.
///
/// # Errors
/// Returns [`Error::InvalidKey`] for an empty signer list, [`Error::InvalidSignature`]
/// for a wrong length or no match, [`Error::Io`] on read failure, or
/// [`Error::InvalidLength`] if the byte count exceeds `u64`.
pub fn verify<'a>(
    signers: &'a [PublicKey],
    file: impl Read,
    signature: &[u8],
) -> Result<&'a PublicKey, Error> {
    if signers.is_empty() {
        return Err(Error::InvalidKey);
    }
    let signature = signature.try_into().map_err(|_| Error::InvalidSignature)?;
    let d = digest(b"", file)?;
    signers
        .iter()
        .find(|pk| pk.vk().verify(&d, &context(pk.hash()), signature).is_ok())
        .ok_or(Error::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::{ENCRYPTION, KEYS, REJECT, SIGNATURES};

    #[test]
    fn detached_vectors() {
        let key = SecretKey::from_seed(&KEYS.bytes("seed")).unwrap();
        let pk = key.public_key();
        let ctx = context(key.public_key_hash());
        let other = SecretKey::from_seed(&ENCRYPTION[0].bytes("recipient_0")).unwrap();
        let signers = [other.public_key(), pk.clone(), pk.clone()];
        for vector in SIGNATURES {
            let sig = vector.sign(&key, &ctx);
            assert_eq!(sig, vector.bytes("signature"));
            let file = vector.file();
            let matched = verify(&signers, file.as_slice(), &sig).unwrap();
            assert!(std::ptr::eq(matched, &signers[1]));
            assert!(matches!(
                verify(&signers[..1], file.as_slice(), &sig),
                Err(Error::InvalidSignature)
            ));
        }
        let wrong_context = REJECT.bytes::<SIGNATURE_SIZE>("signature");
        assert!(matches!(
            verify(&signers, std::io::empty(), &wrong_context),
            Err(Error::InvalidSignature)
        ));
    }

    #[test]
    fn binds_both_key_components_and_context() {
        let key = SecretKey::from_seed(&KEYS.bytes("seed")).unwrap();
        let pk = key.public_key();
        let other = SecretKey::from_seed(&[42; 32]).unwrap().public_key();
        let mixed = PublicKey::signed(other.ek().clone(), key.sk()).unwrap();
        let file = b"example".as_slice();
        let sig = key.sign(file).unwrap();
        assert!(verify(&[mixed], file, &sig).is_err());
        let d = digest(b"", file).unwrap();
        let sig = key.sk().sign(&d, b"actual-trash-v1 signcryption").unwrap();
        assert!(verify(&[pk], file, &sig).is_err());
    }
}
