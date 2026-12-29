//! Identity hashes and internal cryptographic key helpers (`MESSAGES.md §4`).
#[cfg(test)]
mod tests;

pub use actual_trash_identity::Identity;
pub(crate) use actual_trash_identity::{pkh_kem, pkh_mldsa_bytes};
use verified_garbage::{
    error::MlDsaError,
    hashes::sha512::Sha512,
    kdf::hkdf::Hkdf,
    mldsa87::{SigningKey87, VerifyingKey87},
};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;

pub(crate) const MLDSA_PUBLIC_KEY_SIZE: usize = VerifyingKey87::SIZE;
pub(crate) const MLDSA_SIGNATURE_SIZE: usize = VerifyingKey87::SIGNATURE_SIZE;

const _: () = assert!(MLDSA_PUBLIC_KEY_SIZE == 2_592);
const _: () = assert!(SigningKey87::SEED_SIZE == 32);
const _: () = assert!(MLDSA_SIGNATURE_SIZE == 4_627);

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

/// An ML-DSA-87 signing identity, including keys held by external devices.
///
/// The public key must stay fixed throughout an operation. Signing runs on
/// the caller's thread once the complete transcript is available.
pub trait Signer {
    /// Canonical verification key for this identity.
    fn verifying_key(&self) -> &VerifyingKey87;

    /// Sign the exact message in pure mode with the supplied FIPS 204 context
    /// and 32 fresh bytes of hedging randomness. Fail if this is unavailable.
    /// Local diagnostics in [Error::Signing] must never contain secrets.
    fn try_sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>, Error>;
}

impl Signer for SigningKey87 {
    fn verifying_key(&self) -> &VerifyingKey87 {
        self.verifying_key()
    }

    fn try_sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Box<[u8; MLDSA_SIGNATURE_SIZE]>, Error> {
        self.sign(message, context)
            .map(Box::new)
            .map_err(|err| match err {
                MlDsaError::Randomness => Error::Randomness,
                MlDsaError::ContextTooLong | MlDsaError::LoopBound => Error::Cryptography,
            })
    }
}

pub(crate) fn sign_bytes(
    signer: &dyn Signer,
    message: &[u8],
    context: &[u8],
) -> Result<Box<[u8; MLDSA_SIGNATURE_SIZE]>, Error> {
    let signature = signer.try_sign(message, context)?;
    signer
        .verifying_key()
        .verify(message, context, &signature)
        .map_err(|_| Error::Signing("signer returned an invalid signature"))?;
    Ok(signature)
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
