//! Identity hashes and internal cryptographic key helpers (`MESSAGES.md §4`).
#[cfg(test)]
mod tests;

use verified_garbage::{
    error::MlDsaError,
    hashes::sha512::Sha512,
    kdf::hkdf::Hkdf,
    mldsa87::{PreparedSigningKey87, PreparedVerifyingKey87, SigningKey87, VerifyingKey87},
    mlkem1024::EncapsulationKey1024,
};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;

pub(crate) const MLDSA_PUBLIC_KEY_SIZE: usize = VerifyingKey87::SIZE;
pub(crate) const MLDSA_SIGNATURE_SIZE: usize = VerifyingKey87::SIGNATURE_SIZE;

const _: () = assert!(MLDSA_PUBLIC_KEY_SIZE == 2_592);
const _: () = assert!(SigningKey87::SEED_SIZE == 32);
const _: () = assert!(MLDSA_SIGNATURE_SIZE == 4_627);

const MLDSA_HASH_LABEL: &[u8] = b"actual-trash hash:mldsa-key";
const KEM_HASH_LABEL: &[u8] = b"actual-trash hash:kem-key";

/// A 64-byte participant identity, computed as `pkh_mldsa(vk)` (`MESSAGES.md §4.2`).
///
/// Identities let callers identify recipients and acceptable senders compactly
/// without holding the full 2,592-byte `ML-DSA-87` verifying key in advance.
/// Both encrypted messages and detached signatures embed the sender's full
/// [`VerifyingKey87`], so receivers holding only an [`Identity`] can verify
/// signatures and discover the sender's verifying key offline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identity([u8; 64]);

impl Identity {
    /// Size of an identity hash in bytes (`64`).
    pub const SIZE: usize = 64;

    /// Compute the identity hash `pkh_mldsa(vk)` of an `ML-DSA-87` verifying key.
    pub fn from_verifying_key(vk: &VerifyingKey87) -> Self {
        Self(pkh_mldsa(vk))
    }

    /// Construct an identity from its raw 64-byte hash.
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Return the raw 64-byte identity hash.
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl From<&VerifyingKey87> for Identity {
    fn from(vk: &VerifyingKey87) -> Self {
        Self::from_verifying_key(vk)
    }
}

impl From<VerifyingKey87> for Identity {
    fn from(vk: VerifyingKey87) -> Self {
        Self::from_verifying_key(&vk)
    }
}

impl From<[u8; 64]> for Identity {
    fn from(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8; 64]> for Identity {
    fn as_ref(&self) -> &[u8; 64] {
        &self.0
    }
}

pub(crate) fn hkdf_extract(ikm: &[u8]) -> Hkdf<Sha512> {
    let (mut prk, hkdf) = Hkdf::<Sha512>::extract(None, ikm);
    prk.zeroize();
    hkdf
}

pub(crate) fn hkdf_expand<const N: usize>(hkdf: &Hkdf<Sha512>, info: &[u8]) -> Zeroizing<[u8; N]> {
    const { assert!(N <= 255 * Sha512::OUTPUT_SIZE) };
    let mut material = Zeroizing::new([0; N]);
    hkdf.expand(info, &mut *material).unwrap();
    material
}

pub(crate) fn pkh_mldsa(vk: &VerifyingKey87) -> [u8; 64] {
    pkh_mldsa_bytes(vk.as_bytes())
}

pub(crate) fn pkh_mldsa_bytes(vk_bytes: &[u8; MLDSA_PUBLIC_KEY_SIZE]) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(MLDSA_HASH_LABEL);
    h.update(vk_bytes);
    h.finalize()
}

pub(crate) fn pkh_kem(ek: &EncapsulationKey1024) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(KEM_HASH_LABEL);
    h.update(ek.as_bytes());
    h.finalize()
}

fn map_mldsa_err(err: MlDsaError) -> Error {
    match err {
        MlDsaError::Randomness => Error::Randomness,
        MlDsaError::ContextTooLong | MlDsaError::LoopBound => Error::Cryptography,
    }
}

pub(crate) fn generate_ephemeral_key() -> Result<Box<PreparedSigningKey87>, Error> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|_| Error::Randomness)?;
    let sk = SigningKey87::from_seed(&seed).map_err(map_mldsa_err)?;
    Ok(Box::new(sk.prepare()))
}

pub(crate) fn sign_bytes(
    signer: &SigningKey87,
    message: &[u8],
    context: &[u8],
) -> Result<Box<[u8; MLDSA_SIGNATURE_SIZE]>, Error> {
    debug_assert!(context.len() <= u8::MAX as usize);
    signer
        .sign(message, context)
        .map(Box::new)
        .map_err(map_mldsa_err)
}

pub(crate) fn sign_prepared(
    signer: &PreparedSigningKey87,
    message: &[u8],
    context: &[u8],
) -> Result<Box<[u8; MLDSA_SIGNATURE_SIZE]>, Error> {
    debug_assert!(context.len() <= u8::MAX as usize);
    signer
        .sign(message, context)
        .map(Box::new)
        .map_err(map_mldsa_err)
}

pub(crate) fn verify_bytes(
    vk: &VerifyingKey87,
    message: &[u8],
    context: &[u8],
    sig: &[u8; MLDSA_SIGNATURE_SIZE],
) -> Result<(), Error> {
    vk.verify(message, context, sig)
        .map_err(|_| Error::InvalidSignature)
}

pub(crate) fn verify_prepared(
    vk: &PreparedVerifyingKey87,
    message: &[u8],
    context: &[u8],
    sig: &[u8; MLDSA_SIGNATURE_SIZE],
) -> Result<(), Error> {
    vk.verify(message, context, sig)
        .map_err(|_| Error::InvalidSignature)
}
