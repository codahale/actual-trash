use crate::VerifyingKey87;
use std::fmt;

/// Failure to produce a signature with a software or external key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
    Randomness,
    Cryptography,
    /// A local diagnostic that is safe to display.
    Signing(&'static str),
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Randomness => "operating system randomness unavailable",
            Self::Cryptography => "cryptographic operation failed",
            Self::Signing(reason) => reason,
        })
    }
}

impl std::error::Error for SignError {}

/// An ML-DSA-87 signing identity, including keys held by external devices.
///
/// The public key must stay fixed throughout an operation. Signing runs on
/// the caller's thread once the complete transcript is available.
pub trait Signer {
    /// Canonical verification key for this identity.
    fn verifying_key(&self) -> &VerifyingKey87;

    /// Sign the exact message in pure mode with the supplied FIPS 204 context
    /// and 32 fresh bytes of hedging randomness. Fail if this is unavailable.
    /// Local diagnostics in [SignError::Signing] must never contain secrets.
    fn try_sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>, SignError>;
}

/// A signer bound to the verification key observed at the start of an operation.
/// Use this when checking identity policy before calling a signing API. The API
/// must still verify the returned signature against that same key.
pub struct PinnedSigner<'a> {
    signer: &'a dyn Signer,
    vk: &'a VerifyingKey87,
}

impl<'a> PinnedSigner<'a> {
    pub fn new(signer: &'a dyn Signer) -> Self {
        Self {
            signer,
            vk: signer.verifying_key(),
        }
    }
}

impl Signer for PinnedSigner<'_> {
    fn verifying_key(&self) -> &VerifyingKey87 {
        self.vk
    }

    fn try_sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>, SignError> {
        self.signer.try_sign(message, context)
    }
}

#[cfg(feature = "getrandom")]
impl Signer for crate::SigningKey87 {
    fn verifying_key(&self) -> &VerifyingKey87 {
        self.verifying_key()
    }

    fn try_sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>, SignError> {
        use verified_garbage::error::MlDsaError;

        self.sign(message, context)
            .map(Box::new)
            .map_err(|err| match err {
                MlDsaError::Randomness => SignError::Randomness,
                MlDsaError::ContextTooLong | MlDsaError::LoopBound => SignError::Cryptography,
            })
    }
}
