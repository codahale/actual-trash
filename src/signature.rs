//! Detached signatures (§6.3–6.4).
use std::{
    borrow::Borrow,
    collections::HashMap,
    io::{self, Read, Seek, Write},
};

use verified_garbage::{error::MlDsaError, mldsa87::VerifyingKey87};

use crate::{
    Error, PublicKey, SecretKey,
    digest::{self, Hash, Salt, Tree, batch},
};

mod index;
pub use index::{index_signature, strip_index};

pub(crate) const ML_DSA_SIGNATURE_SIZE: usize = VerifyingKey87::SIGNATURE_SIZE;

/// The length of a flat detached signature in bytes.
pub const FLAT_SIGNATURE_SIZE: usize = 32 + ML_DSA_SIGNATURE_SIZE;

const LABEL: &[u8] = b"actual-trash-v1 detached-sig";
const CONTEXT_SIZE: usize = LABEL.len() + 64;
const _: () = assert!(CONTEXT_SIZE <= u8::MAX as usize);

fn context(pk: &PublicKey) -> [u8; CONTEXT_SIZE] {
    let mut ctx = [0; CONTEXT_SIZE];
    ctx[..LABEL.len()].copy_from_slice(LABEL);
    ctx[LABEL.len()..].copy_from_slice(pk.hash());
    ctx
}

type Flat = [u8; FLAT_SIGNATURE_SIZE];

fn transcript(salt: &Salt, length: u64, root: Hash) -> [u8; 104] {
    let mut message = [0; 104];
    message[..32].copy_from_slice(salt);
    message[32..40].copy_from_slice(&length.to_be_bytes());
    message[40..].copy_from_slice(&root);
    message
}

fn split(signature: &Flat) -> (&Salt, &[u8; ML_DSA_SIGNATURE_SIZE]) {
    let (salt, sig) = signature.split_at(32);
    (salt.try_into().unwrap(), sig.try_into().unwrap())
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
        self.sign_file(file, io::sink()).map(|(flat, _, _)| flat)
    }

    /// Sign a file once and write its indexed signature to `output`.
    ///
    /// Supply dedicated, seekable scratch storage (for example, a temporary
    /// file) opened for reading and writing. This overwrites it from offset
    /// zero with pairs of child hashes, 128 bytes per internal node.
    /// Both the input and output may be pipes. The index discloses the
    /// file length and permits checking guesses about individual leaves.
    ///
    /// # Errors
    /// As for [`Self::sign`]. Scratch and output failures return [`Error::Io`].
    pub fn sign_indexed(
        &self,
        file: impl Read,
        mut scratch: impl Read + Write + Seek,
        output: impl Write,
    ) -> Result<(), Error> {
        scratch.rewind()?;
        let (flat, length, root) = self.sign_file(file, &mut scratch)?;
        index::write(&flat, length, &root, scratch, output)
    }

    fn sign_file(&self, file: impl Read, scratch: impl Write) -> Result<(Flat, u64, Hash), Error> {
        let mut salt = [0; 32];
        getrandom::fill(&mut salt).map_err(|_| Error::Randomness)?;
        let (length, root) = digest::build(&salt, file, scratch)?;
        let message = transcript(&salt, length, root);
        let mut flat = [0; FLAT_SIGNATURE_SIZE];
        flat[..32].copy_from_slice(&salt);
        flat[32..].copy_from_slice(&self.sign_bytes(&message, &context(self.as_ref()))?);
        Ok((flat, length, root))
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
    let signature: &Flat = signature.try_into().map_err(|_| Error::InvalidSignature)?;
    Ok(verify_many(signers, file, &[signature], 1)?[0])
}

fn matching_key<'a>(
    signers: &'a [PublicKey],
    message: &[u8; 104],
    signature: &[u8; ML_DSA_SIGNATURE_SIZE],
) -> Option<&'a PublicKey> {
    signers
        .iter()
        .find(|pk| pk.vk().verify(message, &context(pk), signature).is_ok())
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
    let mut trees = HashMap::<Salt, Tree>::new();
    let length = batch::batches(digest::batch_size(), file, u64::MAX, |bytes| {
        if trees.is_empty() {
            for signature in signatures {
                trees.entry(*split(signature.borrow()).0).or_default();
            }
        }
        for (salt, tree) in &mut trees {
            tree.update(salt, bytes, &mut io::sink())?;
        }
        staging.write_all(bytes)
    })?;
    let mut matches = Vec::new();
    let mut remaining = signatures.iter();
    while let Some(signature) = remaining.next() {
        let (salt, sig) = split(signature.borrow());
        let root = match trees.get(salt) {
            Some(tree) => tree.root(salt, &mut io::sink())?,
            None => digest::empty(salt),
        };
        let message = transcript(salt, length, root);
        if let Some(pk) = matching_key(signers, &message, sig)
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
            let sig = vector.bytes("flat");
            let (salt, raw) = split(&sig);
            assert_eq!(salt, &vector.bytes("salt"));
            let message = transcript(salt, vector.u64("length"), vector.bytes("root"));
            assert_eq!(&vector.sign(&key, &ctx, &message), raw);
            let file = vector.file();
            let matched = verify(&signers, file.as_slice(), &sig).unwrap();
            assert!(std::ptr::eq(matched, &signers[1]));
            assert!(matches!(
                verify(&signers[..1], file.as_slice(), &sig),
                Err(Error::InvalidSignature)
            ));
        }
        let wrong_context = REJECT.bytes::<FLAT_SIGNATURE_SIZE>("flat");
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
        let mut sig = sig;
        let salt = split(&sig).0;
        let message = transcript(salt, file.len() as u64, digest::leaf(salt, 0, file));
        sig[32..].copy_from_slice(
            &key.sk()
                .sign(&message, b"actual-trash-v1 signcryption")
                .unwrap(),
        );
        assert!(verify(&[pk], file, &sig).is_err());
    }
}
