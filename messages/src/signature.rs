//! Detached signatures (§7).
use std::{
    borrow::Borrow,
    io::{self, Read, Seek, Write},
};

use crate::{
    Error, Identity, PinnedSigner, Signer, VerifyingKey87, boxed,
    digest::{self, Hash, Salt},
    keys::{MLDSA_PUBLIC_KEY_SIZE, MLDSA_SIGNATURE_SIZE, pkh_mldsa_bytes, sign_bytes},
};

pub(crate) mod index;
mod verify;
pub use index::{index_signature, strip_index};
pub use verify::{OpenedSignature, VerifiedReader, verify_range, verify_reader, verify_stream};

pub(crate) const TAG_FLAT: u8 = 0;
pub(crate) const TAG_INDEXED: u8 = 1;

const VK_OFFSET: usize = 1;
const SALT_OFFSET: usize = VK_OFFSET + MLDSA_PUBLIC_KEY_SIZE;
const SIG_OFFSET: usize = SALT_OFFSET + 32;

/// The result of checking a detached signature (§7.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verification<'a, S> {
    /// The first acceptable signer identity in `signers` that verified the signature.
    pub signer: &'a S,
    /// The authenticated 2,592-byte signer `ML-DSA-87` verifying key `vk_S`
    /// embedded in the signature.
    pub verifying_key: VerifyingKey87,
    /// Authenticated size of the signed file in bytes.
    pub file_len: u64,
}

/// Length of a flat detached signature in bytes: a 1-byte encoding tag (`0`),
/// 2,592-byte verifying key `vk`, 32-byte public salt, and 4,627-byte
/// `ML-DSA-87` signature (7,252 bytes total).
pub const FLAT_SIGNATURE_SIZE: usize = 1 + MLDSA_PUBLIC_KEY_SIZE + 32 + MLDSA_SIGNATURE_SIZE;

pub(crate) const DETACHED_SIG_CTX: &[u8] = b"actual-trash-v1 sig:detached";
const _: () = assert!(DETACHED_SIG_CTX.len() <= u8::MAX as usize);
const _: () = assert!(SALT_OFFSET == 2_593);
const _: () = assert!(SIG_OFFSET == 2_625);
const _: () = assert!(FLAT_SIGNATURE_SIZE == 7_252);

type Flat = [u8; FLAT_SIGNATURE_SIZE];

fn transcript(salt: &Salt, length: u64, root: Hash) -> [u8; 104] {
    let mut message = [0; 104];
    message[..32].copy_from_slice(salt);
    message[32..40].copy_from_slice(&length.to_be_bytes());
    message[40..].copy_from_slice(&root);
    message
}

fn split(
    signature: &Flat,
) -> (
    u8,
    &[u8; MLDSA_PUBLIC_KEY_SIZE],
    &Salt,
    &[u8; MLDSA_SIGNATURE_SIZE],
) {
    let tag = signature[0];
    let vk_bytes: &[u8; MLDSA_PUBLIC_KEY_SIZE] =
        signature[VK_OFFSET..SALT_OFFSET].try_into().unwrap();
    let salt: &Salt = signature[SALT_OFFSET..SIG_OFFSET].try_into().unwrap();
    let sig: &[u8; MLDSA_SIGNATURE_SIZE] = signature[SIG_OFFSET..].try_into().unwrap();
    (tag, vk_bytes, salt, sig)
}

fn find_signer<'a, S: Borrow<Identity>>(
    signers: &'a [S],
    vk_bytes: &[u8; MLDSA_PUBLIC_KEY_SIZE],
) -> Result<&'a S, Error> {
    let id = Identity::from_bytes(pkh_mldsa_bytes(vk_bytes));
    signers
        .iter()
        .find(|signer| (*signer).borrow() == &id)
        .ok_or(Error::InvalidSignature)
}

fn sign_file(
    signer: &dyn Signer,
    mut file: impl Read,
    outboard: &mut dyn Write,
) -> Result<(Box<Flat>, u64, Hash), Error> {
    let signer = PinnedSigner::new(signer);
    let mut salt = [0; 32];
    getrandom::fill(&mut salt).map_err(|_| Error::Randomness)?;
    let (length, root) = digest::build_detached(&salt, &mut file, outboard, &mut io::sink())?;
    let sig = sign_bytes(&signer, &transcript(&salt, length, root), DETACHED_SIG_CTX)?;
    let mut flat = boxed::zeroed::<FLAT_SIGNATURE_SIZE>();
    flat[0] = TAG_FLAT;
    flat[VK_OFFSET..SALT_OFFSET].copy_from_slice(signer.verifying_key().as_bytes());
    flat[SALT_OFFSET..SIG_OFFSET].copy_from_slice(&salt);
    flat[SIG_OFFSET..].copy_from_slice(&*sig);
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
/// [`Error::Randomness`], [`Error::Signing`] or [`Error::Cryptography`].
pub fn sign(signer: &dyn Signer, file: impl Read) -> Result<Box<[u8; FLAT_SIGNATURE_SIZE]>, Error> {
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
/// use actual_trash_messages::{Identity, SigningKey87, sign_indexed, verify};
/// use std::io::Cursor;
///
/// let key = SigningKey87::from_seed(&[3; 32]).unwrap();
/// let signers = [Identity::from(key.verifying_key())];
/// let file = b"release notes".as_slice();
/// let mut indexed = Vec::new();
/// sign_indexed(&key, file, Cursor::new(Vec::new()), &mut indexed)?;
/// verify(&signers, file, indexed.as_slice())?;
/// # Ok::<(), actual_trash_messages::Error>(())
/// ```
///
/// # Errors
/// Returns [`Error::Io`] on read, write, seek, or flush failure,
/// [`Error::InvalidLength`] for files larger than `u64::MAX` bytes, or
/// [`Error::Randomness`], [`Error::Signing`] or [`Error::Cryptography`] if signing fails.
pub fn sign_indexed(
    signer: &dyn Signer,
    file: impl Read,
    mut scratch: impl Read + Write + Seek,
    output: impl Write,
) -> Result<(), Error> {
    scratch.rewind()?;
    let (flat, length, root) = sign_file(signer, file, &mut scratch)?;
    index::write(&flat, length, &root, scratch, output)
}

/// Check a detached signature and return the first acceptable signer identity
/// in `signers` that verifies it along with the authenticated [`VerifyingKey87`]
/// and file length (§7.3).
///
/// Supply the original file, acceptable signer identities (`Identity` or
/// `&Identity`), and either a flat or an indexed signature. This function reads
/// the file once. To check an encrypted message with a recipient's
/// decapsulation key, use [`crate::authenticate`].
///
/// # Errors
/// Returns [`Error::InvalidSignature`] if `signers` is empty, the signature or
/// index is invalid, or no identity matches, [`Error::Io`] on read failure, or
/// [`Error::InvalidLength`] for files larger than `u64::MAX` bytes.
pub fn verify<'a, S: Borrow<Identity>>(
    signers: &'a [S],
    file: impl Read,
    signature: &[u8],
) -> Result<Verification<'a, S>, Error> {
    verify_reader(signers, file, signature, io::sink())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningKey87;
    use crate::vectors::{KEYS, REJECT, SIGNATURES};

    #[test]
    fn detached_vectors() {
        let key = SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap();
        let id = Identity::from(key.verifying_key());
        let other = Identity::from(SigningKey87::from_seed(&[1; 32]).unwrap().verifying_key());
        let signers = [other, id, id];
        for vector in SIGNATURES {
            let sig = vector.bytes("flat");
            let (tag, vk_bytes, salt, raw) = split(&sig);
            assert_eq!(tag, TAG_FLAT);
            assert_eq!(vk_bytes, key.verifying_key().as_bytes());
            assert_eq!(salt, &vector.bytes("salt"));
            let message = transcript(salt, vector.u64("length"), vector.bytes("root"));
            assert_eq!(&*vector.sign(&key, DETACHED_SIG_CTX, &message), raw);
            let file = vector.file();
            let matched = verify(&signers, file.as_slice(), &sig).unwrap();
            assert!(std::ptr::eq(matched.signer, &signers[1]));
            assert_eq!(matched.verifying_key, *key.verifying_key());
            assert_eq!(matched.file_len, file.len() as u64);
            assert!(matches!(
                verify(&signers[..1], file.as_slice(), &sig),
                Err(Error::InvalidSignature)
            ));
        }
        let wrong_context = REJECT.bytes::<FLAT_SIGNATURE_SIZE>("flat_message_ctx");
        assert!(matches!(
            verify(&signers, std::io::empty(), &wrong_context),
            Err(Error::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_wrong_context_and_tag() {
        let key = SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap();
        let id = Identity::from(key.verifying_key());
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

        // Wrong ML-DSA signing context must fail.
        let salt = *split(&sig).2;
        let message = transcript(
            &salt,
            file.len() as u64,
            digest::TreeDomain::DETACHED.leaf(&salt, 0, file),
        );
        sig[SIG_OFFSET..]
            .copy_from_slice(&*sign_bytes(&key, &message, b"actual-trash-v1 sig:message").unwrap());
        assert!(matches!(
            verify(&[id], file, &*sig),
            Err(Error::InvalidSignature)
        ));
    }
}
