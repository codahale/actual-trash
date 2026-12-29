//! CryptoKit keeps the ML-DSA-87 private key bound to this Secure Enclave.
use super::{
    DeviceResult, Error, HardwareKey, Result, SignError, Signature, StoredSigner, VerifyingKey87,
};
use cryptokit::secure_enclave::{
    AccessControl, AccessControlFlags as Flags, AccessControlProtection as Protection,
    SecureEnclaveAuthenticationContext as Authentication, SecureEnclaveMldsa87PrivateKey as Key,
    is_available,
};
use zeroize::Zeroizing;

fn public_key(key: &Key) -> DeviceResult<Box<VerifyingKey87>> {
    let public = key
        .public_key()
        .map_err(|_| SignError::Signing("cannot read Secure Enclave ML-DSA-87 public key"))?;
    let raw = public
        .raw_representation()
        .try_into()
        .map_err(|_| SignError::Signing("invalid Secure Enclave public key length"))?;
    Ok(Box::new(VerifyingKey87::from_bytes(raw)))
}

fn stored(key: &Key) -> Result<StoredSigner> {
    let vk = public_key(key).map_err(|e| Error::local(e.to_string()))?;
    let data = key
        .data_representation()
        .map(Zeroizing::new)
        .map_err(|_| Error::local("cannot save Secure Enclave key reference"))?;
    Ok(StoredSigner::Hardware(vk, HardwareKey::SecureEnclave(data)))
}

pub(super) fn generate() -> Result<StoredSigner> {
    if !is_available().unwrap_or(false) {
        return Err(Error::local("Secure Enclave unavailable"));
    }
    let access = AccessControl::create(
        Protection::WhenUnlockedThisDeviceOnly,
        Flags::PRIVATE_KEY_USAGE | Flags::USER_PRESENCE,
    )
    .map_err(|_| Error::local("cannot require Secure Enclave user presence"))?;
    let key = Key::generate_with_options(Some(&access), None).map_err(|_| {
        Error::local("cannot generate Secure Enclave ML-DSA-87 key (requires an unlocked Mac running macOS 26 or newer)")
    })?;
    stored(&key)
}

pub(super) fn sign(
    vk: &VerifyingKey87,
    data: &[u8],
    message: &[u8],
    context: &[u8],
) -> DeviceResult<Signature> {
    // Use a fresh authentication context for each private operation.
    let auth = Authentication::new()
        .map_err(|_| SignError::Signing("cannot initialize Secure Enclave authentication"))?;
    let key = Key::from_data_representation_with_authentication_context(data, Some(&auth))
        .map_err(|_| SignError::Signing("cannot reopen Secure Enclave key on this Mac"))?;
    if public_key(&key)?.as_ref() != vk {
        return Err(SignError::Signing(
            "Secure Enclave key differs from the enrolled identity",
        ));
    }
    key.sign_with_context(message, Some(context))
        .map_err(|_| SignError::Signing("Secure Enclave signing failed or was canceled"))?
        .into_boxed_slice()
        .try_into()
        .map_err(|_| SignError::Signing("invalid Secure Enclave signature length"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardware::{prove, resolve};
    use actual_trash::{DecapsulationKey1024, Identity, Signer, SigningKey87};
    use actual_trash_client::{
        Mode, Signers,
        store::{ClientStore, Deployment, Publication},
    };

    #[test]
    #[ignore = "requires macOS 26+ and a Secure Enclave, uses disposable keys without prompting"]
    fn enclave_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let log = SigningKey87::from_seed(&[7; 32]).unwrap();
        let pins = Deployment {
            log: (log.verifying_key(), "https://log.test"),
            witnesses: vec![],
            threshold: 0,
            faults: 0,
        };
        let mut store = ClientStore::create(&path, pins.clone()).unwrap();
        let key = stored(&Key::generate().unwrap()).unwrap();
        let (vk, handle) = prove(&store, &key).unwrap();
        let id = store.register_generated_hardware(vk, handle).unwrap();
        drop(key);
        drop(store);
        let mut store = ClientStore::open(&path, pins).unwrap();
        let key = store.signer(id).unwrap();
        let signer = resolve(&key, Mode::Interactive).unwrap();
        let body = b"test message".as_slice();
        let ctx = b"test context";
        let sig = signer.try_sign(body, ctx).unwrap();
        signer.verifying_key().verify(body, ctx, &sig).unwrap();
        assert!(signer.verifying_key().verify(body, b"other", &sig).is_err());
        // Identical signatures would flag deterministic signing.
        assert!(sig != signer.try_sign(body, ctx).unwrap());
        let StoredSigner::Hardware(_, HardwareKey::SecureEnclave(data)) = &key else {
            panic!()
        };
        assert!(sign(log.verifying_key(), data, body, ctx).is_err());
        assert!(sign(signer.verifying_key(), &data[..4], body, ctx).is_err());
        let local = store.local().unwrap();
        let view = local.messages(Mode::Interactive, 0, 0);
        let flat = view.sign(&signer, body).unwrap().value;
        let mut indexed = Vec::new();
        assert_eq!(
            view.sign_indexed(&signer, body, &mut indexed)
                .unwrap()
                .report
                .signer,
            id
        );
        for bytes in [flat.as_slice(), &indexed] {
            assert_eq!(
                view.verify(Signers::Known, body, bytes)
                    .unwrap()
                    .report
                    .signer,
                id
            );
        }
        let dk = DecapsulationKey1024::from_seed(&[8; 64]).unwrap();
        let peer = Identity::from(log.verifying_key());
        let mut encrypted = Vec::new();
        actual_trash::encrypt(
            &signer,
            &[(peer, dk.encapsulation_key())],
            body,
            &mut encrypted,
        )
        .unwrap();
        let mut plain = Vec::new();
        actual_trash::decrypt(&[(peer, &dk)], &[id], encrypted.as_slice(), &mut plain).unwrap();
        assert_eq!(plain, body);
        assert_eq!(store.revoke_certificate(&signer).unwrap().identity(), id);
        for choice in [Publication::Rotate, Publication::SigningOnly] {
            let raw = store.prepare_publish(&signer, choice).unwrap();
            assert_eq!(store.pending_publish(id).unwrap(), Some(raw));
        }
    }

    #[test]
    #[ignore = "requires an unlocked Mac running macOS 26+ with a Secure Enclave, forbids authentication UI"]
    fn enclave_requires_presence() {
        let StoredSigner::Hardware(_, HardwareKey::SecureEnclave(data)) = generate().unwrap()
        else {
            panic!()
        };
        let mut auth = Authentication::new().unwrap();
        auth.set_interaction_not_allowed(true).unwrap();
        let try_sign = |data: &[u8]| {
            let key = Key::from_data_representation_with_authentication_context(data, Some(&auth))
                .unwrap();
            key.sign_with_context(b"test", Some(b"test"))
        };
        // Check the same noninteractive context against a key without the policy.
        let control = Zeroizing::new(Key::generate().unwrap().data_representation().unwrap());
        assert!(try_sign(&control).is_ok());
        assert!(try_sign(&data).is_err());
    }
}
