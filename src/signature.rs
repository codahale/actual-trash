//! Detached signatures (§§6.3–6.4).
use std::io::{self, Read, Seek, Write};

use crate::{
    Error, Identity, SecretKey, boxed,
    digest::{self, Hash, Salt},
    keys::{SLH_PUBLIC_KEY_SIZE, SLH_SIGNATURE_SIZE},
};

mod index;
mod verify;
pub use index::{index_signature, strip_index};
pub use verify::{verify_range, verify_reader, verify_stream};

pub(crate) const TAG_FLAT: u8 = 0;
pub(crate) const TAG_INDEXED: u8 = 1;

/// Length of a flat detached signature in bytes: a 1-byte encoding tag (`0`),
/// 64-byte identity verification key `vk`, 32-byte public salt, and 29,792-byte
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

fn split(signature: &Flat) -> (u8, Identity, &Salt, &[u8; SLH_SIGNATURE_SIZE]) {
    let tag = signature[0];
    let vk = Identity::from_bytes(signature[1..65].try_into().unwrap());
    let salt: &Salt = signature[65..97].try_into().unwrap();
    let sig: &[u8; SLH_SIGNATURE_SIZE] = signature[97..].try_into().unwrap();
    (tag, vk, salt, sig)
}

fn find_signer<S: AsRef<Identity>>(signers: &[S], vk: Identity) -> Result<&S, Error> {
    signers
        .iter()
        .find(|signer| *signer.as_ref() == vk)
        .ok_or(Error::InvalidSignature)
}

impl SecretKey {
    /// Read the file once and return a flat detached signature (§6.3).
    ///
    /// Uses only the `SLH-DSA-SHAKE-256s` identity signing key without
    /// expanding any ML-KEM seeds. Each call generates a fresh public salt.
    /// Use [`Self::sign_indexed`] to include the file length and tree hashes.
    ///
    /// # Errors
    /// Returns [`Error::Io`] on read failure or [`Error::InvalidLength`] for
    /// files larger than `u64::MAX` bytes. Signing can fail with
    /// [`Error::Randomness`] or [`Error::Cryptography`].
    pub fn sign(&self, file: impl Read) -> Result<Box<[u8; FLAT_SIGNATURE_SIZE]>, Error> {
        self.sign_file(file, io::sink()).map(|(flat, _, _)| flat)
    }

    /// Sign a file once and write its indexed signature to `output` (§6.3).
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
    /// use actual_trash::{SecretKey, verify};
    /// use std::io::Cursor;
    ///
    /// let key = SecretKey::generate_signing_only()?;
    /// let file = b"release notes".as_slice();
    /// let mut indexed = Vec::new();
    /// key.sign_indexed(file, Cursor::new(Vec::new()), &mut indexed)?;
    /// verify(&[key.identity()], file, &indexed)?;
    /// # Ok::<(), actual_trash::Error>(())
    /// ```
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

    fn sign_file(
        &self,
        file: impl Read,
        scratch: impl Write,
    ) -> Result<(Box<Flat>, u64, Hash), Error> {
        let mut salt = [0; 32];
        getrandom::fill(&mut salt).map_err(|_| Error::Randomness)?;
        let (length, root) = digest::build(&salt, file, scratch)?;
        let message = transcript(&salt, length, root);
        let mut flat = boxed::zeroed::<FLAT_SIGNATURE_SIZE>();
        flat[0] = TAG_FLAT;
        flat[1..65].copy_from_slice(self.identity().as_bytes());
        flat[65..97].copy_from_slice(&salt);
        flat[97..].copy_from_slice(&*self.sign_bytes(&message, DETACHED_SIG_CTX)?);
        Ok((flat, length, root))
    }
}

/// Check a detached signature and return the first acceptable signer in
/// `signers` that verifies it (§6.4).
///
/// Supply the original file, acceptable signers (either [`Identity`] or
/// [`crate::PublicKeySet`]; ML-KEM validity windows are ignored), and either a
/// flat or an indexed signature. This function reads the file once. To check
/// an encrypted message with a recipient's secret key, use
/// [`crate::authenticate`].
///
/// # Errors
/// Returns [`Error::InvalidKey`] for an empty signer list, [`Error::InvalidSignature`]
/// if the signature or index is invalid or no identity matches, [`Error::Io`] on
/// read failure, or [`Error::InvalidLength`] for files larger than `u64::MAX` bytes.
pub fn verify<'a, S: AsRef<Identity>>(
    signers: &'a [S],
    file: impl Read,
    signature: &[u8],
) -> Result<&'a S, Error> {
    verify_reader(signers, file, signature, io::sink())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::{KEYS, REJECT, SIGNATURES};

    #[test]
    fn detached_vectors() {
        let key = SecretKey::from_slh_seed(&KEYS.bytes("slh_seed"));
        let id = key.identity();
        let other = SecretKey::from_slh_seed(&[1; 96]).identity();
        let signers = [other, id, id];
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
            assert!(std::ptr::eq(matched, &signers[1]));
            assert!(matches!(
                verify(&signers[..1], file.as_slice(), &sig),
                Err(Error::InvalidSignature)
            ));
        }
        for field in ["flat_header_ctx", "flat_pubkey_ctx"] {
            let wrong_context = REJECT.bytes::<FLAT_SIGNATURE_SIZE>(field);
            assert!(matches!(
                verify(&signers, std::io::empty(), &wrong_context),
                Err(Error::InvalidSignature)
            ));
        }
    }

    #[test]
    fn rejects_wrong_context_and_tag() {
        let key = SecretKey::from_slh_seed(&KEYS.bytes("slh_seed"));
        let id = key.identity();
        let file = b"example".as_slice();
        let mut sig = key.sign(file).unwrap();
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
        sig[97..].copy_from_slice(
            &*key
                .sign_bytes(&message, b"actual-trash-v1 sig:header")
                .unwrap(),
        );
        assert!(matches!(
            verify(&[id], file, &*sig),
            Err(Error::InvalidSignature)
        ));
    }
}
