//! Detached signatures (§§6.3–6.4).
use std::io::{self, Read, Seek, Write};

use verified_garbage::{error::MlDsaError, mldsa87::VerifyingKey87};

use crate::{
    Error, PublicKey, SecretKey,
    digest::{self, Hash, Salt},
};

mod index;
mod verify;
pub use index::{index_signature, strip_index};
pub use verify::{verify_range, verify_reader, verify_stream};

pub(crate) const ML_DSA_SIGNATURE_SIZE: usize = VerifyingKey87::SIGNATURE_SIZE;

/// Length of a flat detached signature in bytes: a 64-byte public-key hash,
/// 32-byte public salt, and 4,627-byte ML-DSA-87 signature (4,723 bytes total).
pub const FLAT_SIGNATURE_SIZE: usize = 64 + 32 + ML_DSA_SIGNATURE_SIZE;

const LABEL: &[u8] = b"actual-trash-v1 sig:detached";
const CONTEXT_SIZE: usize = LABEL.len() + 64;
const _: () = assert!(CONTEXT_SIZE <= u8::MAX as usize);
const _: () = assert!(FLAT_SIGNATURE_SIZE == 4723);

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

fn split(signature: &Flat) -> (&[u8; 64], &Salt, &[u8; ML_DSA_SIGNATURE_SIZE]) {
    let (pkh, rest) = signature.split_at(64);
    let (salt, sig) = rest.split_at(32);
    (
        pkh.try_into().unwrap(),
        salt.try_into().unwrap(),
        sig.try_into().unwrap(),
    )
}

fn find_signer<'a>(signers: &'a [PublicKey], pkh: &[u8; 64]) -> Result<&'a PublicKey, Error> {
    signers
        .iter()
        .find(|pk| pk.hash() == pkh)
        .ok_or(Error::InvalidSignature)
}

impl SecretKey {
    /// Read the file once and return a flat detached signature.
    ///
    /// Send the signature alongside the file. Anyone with your public key
    /// can check the file contents with [`verify`]. The signature covers
    /// the bytes read from `file`, excluding external metadata such as its
    /// name and modification time. Each call generates a fresh public salt.
    /// Use [`Self::sign_indexed`] to include the file length and tree hashes.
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
    /// zero with pairs of child hashes, 128 bytes per internal node; any bytes
    /// already present in `scratch` past the newly written records are ignored.
    /// Both `file` and `output` may be pipes, and `output` is flushed on
    /// success. The index discloses the file length and permits checking
    /// guesses about individual 1 MiB leaves.
    ///
    /// # Examples
    ///
    /// ```
    /// use actual_trash::{SecretKey, verify};
    /// use std::io::Cursor;
    ///
    /// let key = SecretKey::generate()?;
    /// let file = b"release notes".as_slice();
    /// let mut indexed = Vec::new();
    /// key.sign_indexed(file, Cursor::new(Vec::new()), &mut indexed)?;
    /// verify(&[key.public_key()], file, &indexed)?;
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

    fn sign_file(&self, file: impl Read, scratch: impl Write) -> Result<(Flat, u64, Hash), Error> {
        let mut salt = [0; 32];
        getrandom::fill(&mut salt).map_err(|_| Error::Randomness)?;
        let (length, root) = digest::build(&salt, file, scratch)?;
        let message = transcript(&salt, length, root);
        let pk = self.as_ref();
        let mut flat = [0; FLAT_SIGNATURE_SIZE];
        flat[..64].copy_from_slice(pk.hash());
        flat[64..96].copy_from_slice(&salt);
        flat[96..].copy_from_slice(&self.sign_bytes(&message, &context(pk))?);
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
/// Supply the original file and either a flat or an indexed signature.
/// This function reads the file once. To check an encrypted message with
/// a recipient's secret key, use [`crate::authenticate`].
///
/// # Errors
/// Returns [`Error::InvalidKey`] for an empty signer list, [`Error::InvalidSignature`]
/// if the signature or index is invalid or no key matches, [`Error::Io`] on
/// read failure, or [`Error::InvalidLength`] for files larger than `u64::MAX` bytes.
pub fn verify<'a>(
    signers: &'a [PublicKey],
    file: impl Read,
    signature: &[u8],
) -> Result<&'a PublicKey, Error> {
    verify_reader(signers, file, signature, io::sink())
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
            let (pkh, salt, raw) = split(&sig);
            assert_eq!(pkh, signers[1].hash());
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
        let other = SecretKey::from_seed(&[42; 64]).unwrap().public_key();
        let mixed = PublicKey::from_parts(other.ek().clone(), pk.vk().clone());
        let file = b"example".as_slice();
        let sig = key.sign(file).unwrap();
        assert!(verify(&[mixed], file, &sig).is_err());
        let mut sig = sig;
        let salt = split(&sig).1;
        let message = transcript(salt, file.len() as u64, digest::leaf(salt, 0, file));
        sig[96..].copy_from_slice(
            &key.sk()
                .sign(&message, b"actual-trash-v1 sig:header")
                .unwrap(),
        );
        assert!(verify(&[pk], file, &sig).is_err());
    }
}
