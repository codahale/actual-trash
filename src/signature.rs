//! Detached signatures (§6.3–6.4).
use std::{
    borrow::Borrow,
    io::{self, Read, Write},
};

use verified_garbage::{error::MlDsaError, mldsa87::VerifyingKey87};

use crate::{
    Error, PublicKey, SecretKey,
    digest::{digest, transcript},
};

/// The exact length of a detached signature in bytes.
pub const SIGNATURE_SIZE: usize = VerifyingKey87::SIGNATURE_SIZE;

const LABEL: &[u8] = b"actual-trash-v1 detached-sig";
const CONTEXT_SIZE: usize = LABEL.len() + 64;
const _: () = assert!(CONTEXT_SIZE <= u8::MAX as usize);

fn context(pk_hash: &[u8; 64]) -> [u8; CONTEXT_SIZE] {
    let mut ctx = [0; CONTEXT_SIZE];
    ctx[..LABEL.len()].copy_from_slice(LABEL);
    ctx[LABEL.len()..].copy_from_slice(pk_hash);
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
        self.sign_digest(&d, &context(self.public_key_hash()))
    }

    pub(crate) fn sign_digest(
        &self,
        digest: &[u8; 64],
        context: &[u8],
    ) -> Result<[u8; SIGNATURE_SIZE], Error> {
        debug_assert!(context.len() <= u8::MAX as usize);
        self.sk().sign(digest, context).map_err(|err| match err {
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
    matching_key(signers, &d, signature).ok_or(Error::InvalidSignature)
}

fn matching_key<'a>(
    signers: &'a [PublicKey],
    digest: &[u8; 64],
    signature: &[u8; SIGNATURE_SIZE],
) -> Option<&'a PublicKey> {
    signers.iter().find(|pk| {
        pk.vk()
            .verify(digest, &context(pk.hash()), signature)
            .is_ok()
    })
}

/// Verify independent detached signatures in one pass over the file.
///
/// Supply the fixed-size arrays returned by [`SecretKey::sign`] or references
/// to them. Each signature counts for its first matching key, as in [`verify`].
/// Return all distinct matches in signature order if at least `threshold`
/// keys match. To require a distinct signer per signature, use `signatures.len()`.
///
/// # Errors
/// Returns [`Error::InvalidKey`] for an empty signer list, [`Error::InvalidSignature`]
/// for a zero or unmet threshold, [`Error::Io`]
/// on read failure, or [`Error::InvalidLength`] if the byte count exceeds `u64`.
pub fn verify_many<'a>(
    signers: &'a [PublicKey],
    file: impl Read,
    signatures: &[impl Borrow<[u8; SIGNATURE_SIZE]>],
    threshold: usize,
) -> Result<Vec<&'a PublicKey>, Error> {
    verify_many_with_staging(signers, file, signatures, threshold, io::sink())
}

/// Like [`verify_many`], copying the file to temporary storage as it is hashed.
///
/// The staging writer receives unverified bytes. Keep them private until
/// this function succeeds and discard them on any error.
///
/// # Errors
/// In addition to [`verify_many`]'s errors, returns [`Error::Io`] on a
/// staging write or flush failure.
pub fn verify_many_with_staging<'a>(
    signers: &'a [PublicKey],
    file: impl Read,
    signatures: &[impl Borrow<[u8; SIGNATURE_SIZE]>],
    threshold: usize,
    mut staging: impl Write,
) -> Result<Vec<&'a PublicKey>, Error> {
    if signers.is_empty() {
        return Err(Error::InvalidKey);
    }
    if threshold == 0 || threshold > signatures.len() || threshold > signers.len() {
        return Err(Error::InvalidSignature);
    }
    let d = transcript(b"", file, None, &mut staging)?;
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
        let ctx = context(key.public_key_hash());
        let other = SecretKey::from_seed(&ENCRYPTION[0].bytes("recipient_0")).unwrap();
        let signers = [other.public_key(), pk.clone(), pk];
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
