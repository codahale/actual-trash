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

fn map_mldsa_err(err: MlDsaError) -> Error {
    match err {
        MlDsaError::Randomness => Error::Randomness,
        MlDsaError::ContextTooLong | MlDsaError::LoopBound => Error::Cryptography,
    }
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

pub(crate) fn verify_bytes(
    vk: &VerifyingKey87,
    message: &[u8],
    context: &[u8],
    sig: &[u8; MLDSA_SIGNATURE_SIZE],
) -> Result<(), Error> {
    vk.verify(message, context, sig)
        .map_err(|_| Error::InvalidSignature)
}
