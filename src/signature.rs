//! Detached signatures (§7).
use std::{
    borrow::Borrow,
    io::{self, Read, Seek, Write},
};

use crate::{
    Error, SigningKey256s, VerifyingKey256s, boxed,
    digest::{self, Hash, Salt},
    keys::{SLH_PUBLIC_KEY_SIZE, SLH_SIGNATURE_SIZE, sign_bytes},
};

mod index;
mod verify;
pub use index::{index_signature, strip_index};
pub use verify::{verify_range, verify_reader, verify_stream};

pub(crate) const TAG_FLAT: u8 = 0;
pub(crate) const TAG_INDEXED: u8 = 1;

/// The result of checking a detached signature (§7.3).
#[derive(Debug, PartialEq, Eq)]
pub struct Verification<'a, S> {
    /// The first acceptable signer in `signers` that verified the signature.
    pub signer: &'a S,
    /// Authenticated size of the signed file in bytes.
    pub file_len: u64,
}

impl<S> Clone for Verification<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S> Copy for Verification<'_, S> {}

/// Length of a flat detached signature in bytes: a 1-byte encoding tag (`0`),
/// 64-byte verifying key `vk`, 32-byte public salt, and 29,792-byte
/// `SLH-DSA-SHAKE-256s` signature (29,889 bytes total).
pub const FLAT_SIGNATURE_SIZE: usize = 1 + SLH_PUBLIC_KEY_SIZE + 32 + SLH_SIGNATURE_SIZE;

pub(crate) const DETACHED_SIG_CTX: &[u8] = b"actual-trash-v1 sig:detached";
const _: () = assert!(DETACHED_SIG_CTX.len() <= u8::MAX as usize);
const _: () = assert!(FLAT_SIGNATURE_SIZE == 29_889);

type Flat = [u8; FLAT_SIGNATURE_SIZE];

fn transcript(salt: &Salt, length: u64, root: Hash) -> [u8; 104] {
    let mut message = [0; 104];
    message[..32].copy_from_slice(salt);
    message[32..40].copy_from_slice(&length.to_be_bytes());
    message[40..].copy_from_slice(&root);
    message
}

fn split(signature: &Flat) -> (u8, VerifyingKey256s, &Salt, &[u8; SLH_SIGNATURE_SIZE]) {
    let tag = signature[0];
    let vk = VerifyingKey256s::from_bytes(signature[1..65].try_into().unwrap());
    let salt: &Salt = signature[65..97].try_into().unwrap();
    let sig: &[u8; SLH_SIGNATURE_SIZE] = signature[97..].try_into().unwrap();
    (tag, vk, salt, sig)
}

fn find_signer<'a, S: Borrow<VerifyingKey256s>>(
    signers: &'a [S],
    vk: &VerifyingKey256s,
) -> Result<&'a S, Error> {
    signers
        .iter()
        .find(|signer| (*signer).borrow() == vk)
        .ok_or(Error::InvalidSignature)
}

fn sign_file(
    signer: &SigningKey256s,
    file: impl Read,
    outboard: &mut impl Write,
) -> Result<(Box<Flat>, u64, Hash), Error> {
    let mut salt = [0; 32];
    getrandom::fill(&mut salt).map_err(|_| Error::Randomness)?;
    let (length, root) = digest::build(&salt, file, outboard)?;
    let sig = sign_bytes(signer, &transcript(&salt, length, root), DETACHED_SIG_CTX)?;
    let mut flat = boxed::zeroed::<FLAT_SIGNATURE_SIZE>();
    flat[0] = TAG_FLAT;
    flat[1..65].copy_from_slice(signer.verifying_key().as_bytes());
    flat[65..97].copy_from_slice(&salt);
    flat[97..].copy_from_slice(&*sig);
    Ok((flat, length, root))
}

/// Read the file once and return a flat detached signature (§7.2).
///
/// Each call generates a fresh public salt. Use [`sign_indexed`] to include
/// the file length and tree hashes.
///
/// # Errors
/// Returns [`Error::Io`] on read failure or [`Error::InvalidLength`] for
/// files larger than `u64::MAX` bytes. Signing can fail with
/// [`Error::Randomness`] or [`Error::Cryptography`].
pub fn sign(
    signer: &SigningKey256s,
    file: impl Read,
) -> Result<Box<[u8; FLAT_SIGNATURE_SIZE]>, Error> {
    sign_file(signer, file, &mut io::sink()).map(|(flat, _, _)| flat)
}

/// Sign a file once and write its indexed signature to `output` (§7.2).
///
/// Supply dedicated, seekable scratch storage (for example, a temporary
/// file) opened for reading and writing. This overwrites it from offset
/// zero with pairs of child hashes, 128 bytes per internal node; any bytes
/// already present in `scratch` past the newly written records are ignored.
/// Both `file` and `output` may be pipes, and `output` is flushed on
/// success.
///
/// # Examples
///
/// ```
/// use actual_trash::{SigningKey256s, sign_indexed, verify};
/// use std::io::Cursor;
///
/// let key = SigningKey256s::generate().unwrap();
/// let signers = [key.verifying_key()];
/// let file = b"release notes".as_slice();
/// let mut indexed = Vec::new();
/// sign_indexed(&key, file, Cursor::new(Vec::new()), &mut indexed)?;
/// verify(&signers, file, indexed.as_slice())?;
/// # Ok::<(), actual_trash::Error>(())
/// ```
///
/// # Errors
/// Returns [`Error::Io`] on read, write, seek, or flush failure,
/// [`Error::InvalidLength`] for files larger than `u64::MAX` bytes, or
/// [`Error::Randomness`] / [`Error::Cryptography`] if signing fails.
pub fn sign_indexed(
    signer: &SigningKey256s,
    file: impl Read,
    mut scratch: impl Read + Write + Seek,
    output: impl Write,
) -> Result<(), Error> {
    scratch.rewind()?;
    let (flat, length, root) = sign_file(signer, file, &mut scratch)?;
    index::write(&flat, length, &root, scratch, output)
}

/// Check a detached signature and return the first acceptable signer in
/// `signers` that verifies it along with the authenticated file length (§7.3).
///
/// Supply the original file, acceptable signers (`VerifyingKey256s` or
/// `&VerifyingKey256s`), and either a flat or an indexed signature. This
/// function reads the file once. To check an encrypted message with a
/// recipient's decapsulation key, use [`crate::authenticate`].
///
/// # Errors
/// Returns [`Error::InvalidSignature`] if `signers` is empty, the signature or
/// index is invalid, or no identity matches, [`Error::Io`] on read failure, or
/// [`Error::InvalidLength`] for files larger than `u64::MAX` bytes.
pub fn verify<'a, S: Borrow<VerifyingKey256s>>(
    signers: &'a [S],
    file: impl Read,
    signature: &[u8],
) -> Result<Verification<'a, S>, Error> {
    verify_reader(signers, file, signature, io::sink())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::{KEYS, REJECT, SIGNATURES};

    #[test]
    fn detached_vectors() {
        let key = SigningKey256s::from_seed(&KEYS.bytes("slh_seed"));
        let id = key.verifying_key().clone();
        let other = SigningKey256s::from_seed(&[1; 96]).verifying_key().clone();
        let signers = [other, id.clone(), id.clone()];
        for vector in SIGNATURES {
            let sig = vector.bytes("flat");
            let (tag, vk, salt, raw) = split(&sig);
            assert_eq!(tag, TAG_FLAT);
            assert_eq!(vk, id);
            assert_eq!(salt, &vector.bytes("salt"));
            let message = transcript(salt, vector.u64("length"), vector.bytes("root"));
            assert_eq!(&*vector.sign(&key, DETACHED_SIG_CTX, &message), raw);
            let file = vector.file();
            let matched = verify(&signers, file.as_slice(), &sig).unwrap();
            assert!(std::ptr::eq(matched.signer, &signers[1]));
            assert_eq!(matched.file_len, file.len() as u64);
            assert!(matches!(
                verify(&signers[..1], file.as_slice(), &sig),
                Err(Error::InvalidSignature)
            ));
        }
        let wrong_context = REJECT.bytes::<FLAT_SIGNATURE_SIZE>("flat_header_ctx");
        assert!(matches!(
            verify(&signers, std::io::empty(), &wrong_context),
            Err(Error::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_wrong_context_and_tag() {
        let key = SigningKey256s::from_seed(&KEYS.bytes("slh_seed"));
        let id = key.verifying_key();
        let file = b"example".as_slice();
        let mut sig = sign(&key, file).unwrap();
        assert!(verify(&[id], file, &*sig).is_ok());

        // Non-zero tag on flat-length signature must fail.
        sig[0] = 2;
        assert!(matches!(
            verify(&[id], file, &*sig),
            Err(Error::InvalidSignature)
        ));
        sig[0] = TAG_INDEXED;
        assert!(matches!(
            verify(&[id], file, &*sig),
            Err(Error::InvalidSignature)
        ));
        sig[0] = TAG_FLAT;

        // Wrong SLH-DSA signing context must fail.
        let salt = *split(&sig).2;
        let message = transcript(&salt, file.len() as u64, digest::leaf(&salt, 0, file));
        sig[97..]
            .copy_from_slice(&*sign_bytes(&key, &message, b"actual-trash-v1 sig:header").unwrap());
        assert!(matches!(
            verify(&[id], file, &*sig),
            Err(Error::InvalidSignature)
        ));
    }
}
