//! Internal key helpers and constants (`MESSAGES.md §4`).
#[cfg(test)]
mod tests;

use verified_garbage::{
    error::SlhDsaError,
    hashes::sha512::Sha512,
    kdf::hkdf::Hkdf,
    mlkem1024::EncapsulationKey1024,
    slhdsa_shake_256s::{SigningKey256s, VerifyingKey256s},
};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;

pub(crate) const SLH_SIGNATURE_SIZE: usize = VerifyingKey256s::SIGNATURE_SIZE;
pub(crate) const SLH_PUBLIC_KEY_SIZE: usize = VerifyingKey256s::SIZE;

const _: () = assert!(SLH_PUBLIC_KEY_SIZE == 64);
const _: () = assert!(SigningKey256s::SIZE == 128);
const _: () = assert!(SigningKey256s::SEED_SIZE == 96);
const _: () = assert!(SLH_SIGNATURE_SIZE == 29_792);

const KEM_HASH_LABEL: &[u8] = b"actual-trash hash:kem-key";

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

pub(crate) fn pkh_kem(ek: &EncapsulationKey1024) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(KEM_HASH_LABEL);
    h.update(ek.as_bytes());
    h.finalize()
}

pub(crate) fn sign_bytes(
    signer: &SigningKey256s,
    message: &[u8],
    context: &[u8],
) -> Result<Box<[u8; SLH_SIGNATURE_SIZE]>, Error> {
    debug_assert!(context.len() <= u8::MAX as usize);
    signer
        .sign(message, context)
        .map(Box::new)
        .map_err(|err| match err {
            SlhDsaError::Randomness => Error::Randomness,
            SlhDsaError::ContextTooLong => Error::Cryptography,
        })
}

pub(crate) fn verify_bytes(
    vk: &VerifyingKey256s,
    message: &[u8],
    context: &[u8],
    sig: &[u8; SLH_SIGNATURE_SIZE],
) -> Result<(), Error> {
    vk.verify(message, context, sig)
        .map_err(|_| Error::InvalidSignature)
}
