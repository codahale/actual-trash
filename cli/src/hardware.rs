//! Device access is deferred until the protocol has accepted the operation.
use crate::{
    Error, Result,
    args::{Provider, Token},
};
use actual_trash::{Error as SignError, Identity, Signer, VerifyingKey87};
use actual_trash_client::{
    Mode,
    store::{ClientStore, Error as StoreError, HardwareKey, StoredSigner},
};

#[cfg(all(target_os = "macos", feature = "secure-enclave"))]
mod enclave;
#[cfg(feature = "yubikey")]
mod yubikey;

type Signature = Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>;
type DeviceResult<T> = std::result::Result<T, SignError>;

pub(crate) fn description(store: &ClientStore<'_>, id: Identity) -> Result<String> {
    Ok(match store.signer(id) {
        Ok(StoredSigner::Software(_)) => "software".into(),
        Ok(StoredSigner::Hardware(_, HardwareKey::SecureEnclave(_))) => "secure-enclave".into(),
        Ok(StoredSigner::Hardware(_, HardwareKey::YubiKey { serial, slot })) => {
            format!("yubikey serial={serial} slot={slot:02x}")
        }
        Err(StoreError::MissingSigningKey) => "external".into(),
        Err(e) => return Err(e.into()),
    })
}

fn interactive(mode: Mode) -> Result<()> {
    if mode == Mode::Automated {
        return Err(Error::reject("operation rejected"));
    }
    Ok(())
}

pub(crate) fn resolve(key: &StoredSigner, mode: Mode) -> Result<impl Signer + '_> {
    if let StoredSigner::Hardware(_, handle) = key {
        interactive(mode)?;
        match handle {
            HardwareKey::SecureEnclave(_)
                if !cfg!(all(target_os = "macos", feature = "secure-enclave")) =>
            {
                return Err(Error::local(ENCLAVE_UNAVAILABLE));
            }
            HardwareKey::YubiKey { .. } if !cfg!(feature = "yubikey") => {
                return Err(Error::local(YUBIKEY_UNAVAILABLE));
            }
            _ => {}
        }
    }
    Ok(Resolved(key))
}

struct Resolved<'a>(&'a StoredSigner);

impl Signer for Resolved<'_> {
    fn verifying_key(&self) -> &VerifyingKey87 {
        match self.0 {
            StoredSigner::Software(sk) => sk.verifying_key(),
            StoredSigner::Hardware(vk, _) => vk,
        }
    }

    fn try_sign(&self, message: &[u8], context: &[u8]) -> DeviceResult<Signature> {
        match self.0 {
            StoredSigner::Software(sk) => sk.try_sign(message, context),
            #[cfg(all(target_os = "macos", feature = "secure-enclave"))]
            StoredSigner::Hardware(vk, HardwareKey::SecureEnclave(data)) => {
                enclave::sign(vk, data, message, context)
            }
            #[cfg(not(all(target_os = "macos", feature = "secure-enclave")))]
            StoredSigner::Hardware(_, HardwareKey::SecureEnclave(_)) => {
                Err(SignError::Signing(ENCLAVE_UNAVAILABLE))
            }
            #[cfg(feature = "yubikey")]
            StoredSigner::Hardware(vk, HardwareKey::YubiKey { serial, slot }) => {
                yubikey::sign(vk, *serial, *slot, message, context)
            }
            #[cfg(not(feature = "yubikey"))]
            StoredSigner::Hardware(_, HardwareKey::YubiKey { .. }) => {
                Err(SignError::Signing(YUBIKEY_UNAVAILABLE))
            }
        }
    }
}

const ENCLAVE_UNAVAILABLE: &str =
    "Secure Enclave requires a macOS build with the secure-enclave feature";
const YUBIKEY_UNAVAILABLE: &str = "YubiKey requires a build with the yubikey feature";

pub(crate) fn generate(
    store: &mut ClientStore<'_>,
    mode: Mode,
    provider: Provider,
) -> Result<Identity> {
    interactive(mode)?;
    let key = match provider {
        #[cfg(all(target_os = "macos", feature = "secure-enclave"))]
        Provider::SecureEnclave => enclave::generate()?,
        #[cfg(not(all(target_os = "macos", feature = "secure-enclave")))]
        Provider::SecureEnclave => return Err(Error::local(ENCLAVE_UNAVAILABLE)),
        Provider::YubiKey(token) => token_key(token, true)?,
    };
    let (vk, handle) = prove(store, &key)?;
    Ok(store.register_generated_hardware(vk, handle)?)
}

pub(crate) fn attach(store: &mut ClientStore<'_>, mode: Mode, token: Token) -> Result<Identity> {
    interactive(mode)?;
    let key = token_key(token, false)?;
    let (vk, handle) = prove(store, &key)?;
    Ok(store.attach_hardware(vk, handle)?)
}

#[cfg(feature = "yubikey")]
fn token_key(token: Token, generate: bool) -> Result<StoredSigner> {
    yubikey::key(token, generate).map_err(|e| Error::local(e.to_string()))
}

#[cfg(not(feature = "yubikey"))]
fn token_key(_token: Token, _generate: bool) -> Result<StoredSigner> {
    Err(Error::local(YUBIKEY_UNAVAILABLE))
}

fn prove<'a>(
    store: &ClientStore<'_>,
    key: &'a StoredSigner,
) -> Result<(&'a VerifyingKey87, &'a HardwareKey)> {
    let StoredSigner::Hardware(vk, handle) = key else {
        return Err(Error::local("expected a hardware key"));
    };
    prove_possession(store, &Resolved(key))?;
    Ok((vk, handle))
}

fn prove_possession<'a>(
    store: &ClientStore<'_>,
    signer: &'a dyn Signer,
) -> Result<&'a VerifyingKey87> {
    const CONTEXT: &[u8] = b"actual-trash-v1 local:enroll";
    let vk = signer.verifying_key();
    let id = Identity::from(vk);
    let client = store.client()?;
    if id == client.log_id() || client.policy().witness_ids().any(|w| w == id) {
        return Err(StoreError::OperatorKey.into());
    }
    let mut challenge = [0; 32];
    getrandom::fill(&mut challenge).map_err(|_| StoreError::Randomness)?;
    let sig = signer
        .try_sign(&challenge, CONTEXT)
        .map_err(|e| Error::local(e.to_string()))?;
    vk.verify(&challenge, CONTEXT, &sig)
        .map_err(|_| Error::reject("device signature failed verification"))?;
    Ok(vk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actual_trash::SigningKey87;
    use actual_trash_client::store::{Deployment, Publication};
    use std::cell::Cell;

    struct Device<'a> {
        key: &'a SigningKey87,
        calls: Cell<usize>,
        fail: Cell<bool>,
    }

    impl Signer for Device<'_> {
        fn verifying_key(&self) -> &VerifyingKey87 {
            self.key.verifying_key()
        }

        fn try_sign(&self, message: &[u8], context: &[u8]) -> DeviceResult<Signature> {
            self.calls.set(self.calls.get() + 1);
            if self.fail.get() {
                return Ok(Box::new([0; VerifyingKey87::SIGNATURE_SIZE]));
            }
            self.key.try_sign(message, context)
        }
    }

    #[test]
    fn enrollment_and_publication_require_valid_signatures() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client");
        let log = SigningKey87::from_seed(&[1; 32]).unwrap();
        let pins = Deployment {
            log: (log.verifying_key(), "https://log.test"),
            witnesses: vec![],
            threshold: 0,
            faults: 0,
        };
        let mut store = ClientStore::create(&path, pins.clone()).unwrap();
        let handle = HardwareKey::YubiKey {
            serial: 123,
            slot: 0x9c,
        };
        let key = SigningKey87::from_seed(&[2; 32]).unwrap();
        let mut device = Device {
            key: &log,
            calls: Cell::new(0),
            fail: Cell::new(true),
        };
        assert!(prove_possession(&store, &device).is_err());
        assert_eq!(device.calls.get(), 0);
        device.key = &key;
        assert!(prove_possession(&store, &device).is_err());
        assert!(store.client().unwrap().snapshot().own.is_empty());
        device.fail.set(false);
        let vk = prove_possession(&store, &device).unwrap();
        let id = store.attach_hardware(vk, &handle).unwrap();
        assert_eq!(
            description(&store, id).unwrap(),
            "yubikey serial=123 slot=9c"
        );
        assert!(resolve(&store.signer(id).unwrap(), Mode::Automated).is_err());
        assert!(generate(&mut store, Mode::Automated, Provider::SecureEnclave).is_err());
        let cert = store.revoke_certificate(&device).unwrap();
        assert_eq!(cert.identity(), id);
        let raw = store.prepare_publish(&device, Publication::Rotate).unwrap();
        device.fail.set(true);
        assert!(store.revoke_certificate(&device).is_err());
        assert!(
            store
                .prepare_publish(&device, Publication::SigningOnly)
                .is_err()
        );
        drop(store);
        let store = ClientStore::open(path, pins).unwrap();
        assert_eq!(store.pending_publish(id).unwrap(), Some(raw));
        assert_eq!(store.local().unwrap().receiver_keys().count(), 1);
        assert_eq!(device.calls.get(), 6);
    }
}
