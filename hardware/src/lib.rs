//! Interactive ML-DSA-87 signers for Actual Trash.
//!
//! Enable `yubikey` for USB PIV or `secure-enclave` for macOS.
//! Enrollment proves possession by signing a fresh challenge. Keep the
//! verification key and device reference together in trusted storage.
#![forbid(unsafe_code)]

#[cfg(all(target_os = "macos", feature = "secure-enclave"))]
mod enclave;
#[cfg(all(target_os = "macos", feature = "secure-enclave"))]
pub use enclave::SecureEnclaveKey;

#[cfg(feature = "yubikey")]
mod yubikey;
#[cfg(feature = "yubikey")]
pub use yubikey::YubiKey;

#[cfg(any(
    feature = "yubikey",
    all(target_os = "macos", feature = "secure-enclave")
))]
fn prove_device(
    signer: &dyn actual_trash_identity::Signer,
) -> Result<(), actual_trash_identity::SignError> {
    use actual_trash_identity::SignError;
    const CONTEXT: &[u8] = b"actual-trash-v1 local:enroll";
    let vk = signer.verifying_key();
    let mut challenge = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(&mut *challenge).map_err(|_| SignError::Randomness)?;
    let sig = signer.try_sign(&*challenge, CONTEXT)?;
    vk.verify(&*challenge, CONTEXT, &sig)
        .map_err(|_| SignError::Signing("device signature failed verification"))
}
