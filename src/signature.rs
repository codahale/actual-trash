//! Detached signatures (§6.3–6.4).
use std::{
    borrow::Borrow,
    io::{self, Read, Write},
};

use verified_garbage::{error::MlDsaError, mldsa87::VerifyingKey87};

use crate::{Error, PublicKey, SecretKey, digest::digest};

pub(crate) const ML_DSA_SIGNATURE_SIZE: usize = VerifyingKey87::SIGNATURE_SIZE;

/// The length of a flat detached signature in bytes.
pub const FLAT_SIGNATURE_SIZE: usize = ML_DSA_SIGNATURE_SIZE;

const LABEL: &[u8] = b"actual-trash-v1 detached-sig";
const CONTEXT_SIZE: usize = LABEL.len() + 64;
const _: () = assert!(CONTEXT_SIZE <= u8::MAX as usize);

fn context(pk: &PublicKey) -> [u8; CONTEXT_SIZE] {
    let mut ctx = [0; CONTEXT_SIZE];
    ctx[..LABEL.len()].copy_from_slice(LABEL);
    ctx[LABEL.len()..].copy_from_slice(pk.hash());
    ctx
}

impl SecretKey {
    /// Read the file once and return a detached ML-DSA-87 signature.
    ///
    /// Send the signature alongside the file. Anyone with your public key
    /// can check the file contents with [`verify`]. The signature covers
    /// the bytes read from `file`, excluding external metadata such as its
    /// name and modification time. Each call uses fresh randomness.
    ///
    /// # Errors
    /// Returns [`Error::Io`] on read failure or [`Error::InvalidLength`] for
    /// files larger than `u64::MAX` bytes. Signing can fail with
    /// [`Error::Randomness`] or [`Error::Cryptography`].
    pub fn sign(&self, file: impl Read) -> Result<[u8; FLAT_SIGNATURE_SIZE], Error> {
        let d = digest(file, io::sink())?;
        self.sign_bytes(&d, &context(self.as_ref()))
    }

    pub(crate) fn sign_bytes(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_SIGNATURE_SIZE], Error> {
        debug_assert!(context.len() <= u8::MAX as usize);
        self.sk().sign(message, context).map_err(|err| match err {
            MlDsaError::Randomness => Error::Randomness,
            _ => Error::Cryptography,
        })
    }
}

/// Check a detached signature and return the first public key in `signers`
/// that verifies it.
///
/// Supply the original file and the signature from [`SecretKey::sign`].
/// This function reads the file once. To check an encrypted message with
/// a recipient's secret key, use [`crate::authenticate`].
///
/// # Errors
/// Returns [`Error::InvalidKey`] for an empty signer list, [`Error::InvalidSignature`]
/// if the signature has the wrong length or no key matches, [`Error::Io`] on
/// read failure, or [`Error::InvalidLength`] for files larger than `u64::MAX` bytes.
pub fn verify<'a>(
    signers: &'a [PublicKey],
    file: impl Read,
    signature: &[u8],
) -> Result<&'a PublicKey, Error> {
    if signers.is_empty() {
        return Err(Error::InvalidKey);
    }
    let signature = signature.try_into().map_err(|_| Error::InvalidSignature)?;
    let d = digest(file, io::sink())?;
    matching_key(signers, &d, signature).ok_or(Error::InvalidSignature)
}

fn matching_key<'a>(
    signers: &'a [PublicKey],
    digest: &[u8; 64],
    signature: &[u8; FLAT_SIGNATURE_SIZE],
) -> Option<&'a PublicKey> {
    signers
        .iter()
        .find(|pk| pk.vk().verify(digest, &context(pk), signature).is_ok())
}

/// Check for signatures from at least `threshold` distinct keys in one pass
/// over the file.
///
/// Supply the fixed-size arrays returned by [`SecretKey::sign`] or references
/// to them. Each signature counts toward the first key in `signers` that
/// verifies it. Multiple signatures from one key count only once. Set
/// `threshold` to `signatures.len()` to require a different key for every
/// signature.
///
/// On success, returns all matching keys in the order they first matched,
/// even if more than `threshold` keys match.
///
/// # Errors
/// Returns [`Error::InvalidKey`] for an empty signer list, [`Error::InvalidSignature`]
/// if `threshold` is zero or too few distinct keys match, [`Error::Io`] on
/// read failure, or [`Error::InvalidLength`] for files larger than `u64::MAX` bytes.
pub fn verify_many<'a>(
    signers: &'a [PublicKey],
    file: impl Read,
    signatures: &[impl Borrow<[u8; FLAT_SIGNATURE_SIZE]>],
    threshold: usize,
) -> Result<Vec<&'a PublicKey>, Error> {
    verify_many_with_staging(signers, file, signatures, threshold, io::sink())
}

/// Check signatures as in [`verify_many`] and copy the exact bytes being
/// checked to `staging`.
///
/// Use this to save a verified copy when reading from a pipe or a file
/// that might change. The copy happens before verification finishes.
/// Keep it private until this function succeeds and discard it on any error.
///
/// # Errors
/// In addition to [`verify_many`]'s errors, returns [`Error::Io`] on a
/// staging write or flush failure.
pub fn verify_many_with_staging<'a>(
    signers: &'a [PublicKey],
    file: impl Read,
    signatures: &[impl Borrow<[u8; FLAT_SIGNATURE_SIZE]>],
    threshold: usize,
    mut staging: impl Write,
) -> Result<Vec<&'a PublicKey>, Error> {
    if signers.is_empty() {
        return Err(Error::InvalidKey);
    }
    if threshold == 0 || threshold > signatures.len() || threshold > signers.len() {
        return Err(Error::InvalidSignature);
    }
    let d = digest(file, &mut staging)?;
    let mut matches = Vec::new();
    let mut remaining = signatures.iter();
    while let Some(signature) = remaining.next() {
        if let Some(pk) = matching_key(signers, &d, signature.borrow())
            && !matches.contains(&pk)
        {
            matches.push(pk);
            // Return all matches, even beyond the threshold.
            if matches.len() == signers.len() {
                break;
            }
        }
        if matches.len() + remaining.len() < threshold {
            return Err(Error::InvalidSignature);
        }
    }
    staging.flush()?;
    Ok(matches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::{ENCRYPTION, KEYS, REJECT, SIGNATURES};

    #[test]
    fn detached_vectors() {
        let key = SecretKey::from_seed(&KEYS.bytes("seed")).unwrap();
        let pk = key.public_key();
        let ctx = context(&pk);
        let other = SecretKey::from_seed(&ENCRYPTION[0].bytes("recipient_0")).unwrap();
        let signers = [other.public_key(), pk.clone(), pk];
        for vector in SIGNATURES {
            let sig = vector.sign(&key, &ctx, &vector.bytes::<64>("d"));
            assert_eq!(sig, vector.bytes("signature"));
            let file = vector.file();
            let matched = verify(&signers, file.as_slice(), &sig).unwrap();
            assert!(std::ptr::eq(matched, &signers[1]));
            assert!(matches!(
                verify(&signers[..1], file.as_slice(), &sig),
                Err(Error::InvalidSignature)
            ));
        }
        let wrong_context = REJECT.bytes::<FLAT_SIGNATURE_SIZE>("signature");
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
        let mixed = PublicKey::from_parts(other.ek().clone(), pk.vk().clone());
        let file = b"example".as_slice();
        let sig = key.sign(file).unwrap();
        assert!(verify(&[mixed], file, &sig).is_err());
        let d = digest(file, io::sink()).unwrap();
        let sig = key.sk().sign(&d, b"actual-trash-v1 signcryption").unwrap();
        assert!(verify(&[pk], file, &sig).is_err());
    }
}
