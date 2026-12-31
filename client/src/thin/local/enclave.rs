//! CryptoKit keeps the ML-DSA-87 private key bound to this Secure Enclave.
use super::{
    ClientStore, Error, Identity, SavedSigner, SecureEnclaveKey, Signer, VerifyingKey87, sign_error,
};
use actual_trash_identity::SignError;
use cryptokit::secure_enclave::{
    AccessControl, AccessControlFlags as Flags, AccessControlProtection as Protection,
    SecureEnclaveAuthenticationContext as Authentication, SecureEnclaveMldsa87PrivateKey as Key,
    is_available,
};
use zeroize::Zeroizing;

fn failure(error: cryptokit::CryptoKitError, fallback: &'static str) -> SignError {
    use cryptokit::CryptoKitError as Error;
    SignError::Signing(match error {
        Error::AuthenticationCanceled(_) => "Secure Enclave authentication canceled",
        Error::AuthenticationInterrupted(_) => "Secure Enclave authentication interrupted",
        Error::AuthenticationFailed(_) => "Secure Enclave authentication failed",
        Error::SignatureFailed(_) => "Secure Enclave signing did not complete",
        _ => fallback,
    })
}

fn authentication(reason: &str) -> Result<Authentication, SignError> {
    let mut auth = Authentication::new()
        .map_err(|_| SignError::Signing("cannot initialize Secure Enclave authentication"))?;
    auth.set_localized_reason(reason)
        .map_err(|_| SignError::Signing("cannot set Secure Enclave authentication reason"))?;
    Ok(auth)
}

fn public_key(key: &Key) -> Result<Box<VerifyingKey87>, SignError> {
    let public = key
        .public_key()
        .map_err(|_| SignError::Signing("cannot read Secure Enclave ML-DSA-87 public key"))?;
    let raw = public
        .raw_representation()
        .try_into()
        .map_err(|_| SignError::Signing("invalid Secure Enclave public key length"))?;
    Ok(Box::new(VerifyingKey87::from_bytes(raw)))
}

fn generate() -> Result<SecureEnclaveKey, Error> {
    if !is_available().unwrap_or(false) {
        return Err(Error::Signing("Secure Enclave unavailable"));
    }
    let access = AccessControl::create(
        Protection::WhenUnlockedThisDeviceOnly,
        Flags::PRIVATE_KEY_USAGE | Flags::USER_PRESENCE,
    )
    .map_err(|_| Error::Signing("cannot require Secure Enclave user presence"))?;
    let auth = authentication(SecureEnclaveKey::ENROLLMENT_REASON).map_err(sign_error)?;
    let key = Key::generate_with_options(Some(&access), Some(&auth)).map_err(|error| {
        sign_error(failure(
            error,
            "cannot generate Secure Enclave ML-DSA-87 key (requires an unlocked Mac running macOS 26 or newer)",
        ))
    })?;
    let vk = public_key(&key).map_err(sign_error)?;
    let data = key
        .data_representation()
        .map(Zeroizing::new)
        .map_err(|_| Error::Signing("cannot save Secure Enclave key reference"))?;
    SecureEnclaveKey::from_trusted(vk, data).ok_or(Error::InvalidHardwareKey)
}

impl ClientStore<'_> {
    /// Generate a device-bound key requiring user presence for every signature.
    /// Reopen it and prove possession before saving its opaque representation.
    pub fn generate_secure_enclave(&mut self) -> Result<Identity, Error> {
        self.check()?;
        let key = generate()?;
        let id = self.prove_device(&key.signer(SecureEnclaveKey::ENROLLMENT_REASON))?;
        self.bind_signer(id, SavedSigner::Enclave(key.vk, key.data), true)
    }
}

impl SecureEnclaveKey {
    /// Reason supplied to macOS for the proof of possession at enrollment.
    pub const ENROLLMENT_REASON: &str = "create a new hardware signing identity";

    /// Supply trusted display text for the macOS authentication prompt.
    /// The reason never changes the signed bytes or ML-DSA context.
    pub fn signer<'a>(&'a self, reason: &'a str) -> impl Signer + 'a {
        EnclaveSigner { key: self, reason }
    }
}

struct EnclaveSigner<'a> {
    key: &'a SecureEnclaveKey,
    reason: &'a str,
}

impl Signer for EnclaveSigner<'_> {
    fn verifying_key(&self) -> &VerifyingKey87 {
        self.key.verifying_key()
    }

    fn try_sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>, SignError> {
        // Use a fresh authentication context for each private operation.
        let auth = authentication(self.reason)?;
        let key =
            Key::from_data_representation_with_authentication_context(&self.key.data, Some(&auth))
                .map_err(|error| failure(error, "cannot reopen Secure Enclave key on this Mac"))?;
        if public_key(&key)? != self.key.vk {
            return Err(SignError::Signing(
                "Secure Enclave key differs from the enrolled identity",
            ));
        }
        key.sign_with_context(message, Some(context))
            .map_err(|error| failure(error, "Secure Enclave signing failed"))?
            .into_boxed_slice()
            .try_into()
            .map_err(|_| SignError::Signing("invalid Secure Enclave signature length"))
    }
}
