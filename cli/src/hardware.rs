//! Device access is deferred until the protocol has accepted the operation.
use crate::{
    Error, Result,
    args::{Provider, Token},
};
use actual_trash::{Error as SignError, Identity, Signer, VerifyingKey87};
use actual_trash_client::{
    Mode,
    store::{ClientStore, Error as StoreError, StoredSigner},
};

#[cfg(feature = "yubikey")]
mod yubikey;

type Signature = Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>;
type DeviceResult<T> = std::result::Result<T, SignError>;

pub(crate) fn description(store: &ClientStore<'_>, id: Identity) -> Result<String> {
    Ok(match store.signer(id) {
        Ok(StoredSigner::Software(_)) => "software".into(),
        Ok(StoredSigner::SecureEnclave(_)) => "secure-enclave".into(),
        Ok(StoredSigner::YubiKey { serial, slot, .. }) => {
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
    if !matches!(key, StoredSigner::Software(_)) {
        interactive(mode)?;
    }
    #[cfg(not(all(target_os = "macos", feature = "secure-enclave")))]
    if matches!(key, StoredSigner::SecureEnclave(_)) {
        return Err(Error::local(ENCLAVE_UNAVAILABLE));
    }
    #[cfg(not(feature = "yubikey"))]
    if matches!(key, StoredSigner::YubiKey { .. }) {
        return Err(Error::local(YUBIKEY_UNAVAILABLE));
    }
    Ok(Resolved(key))
}

struct Resolved<'a>(&'a StoredSigner);

impl Signer for Resolved<'_> {
    fn verifying_key(&self) -> &VerifyingKey87 {
        match self.0 {
            StoredSigner::Software(sk) => sk.verifying_key(),
            StoredSigner::YubiKey { vk, .. } => vk,
            StoredSigner::SecureEnclave(key) => key.verifying_key(),
        }
    }

    fn try_sign(&self, message: &[u8], context: &[u8]) -> DeviceResult<Signature> {
        match self.0 {
            StoredSigner::Software(sk) => sk.try_sign(message, context),
            #[cfg(all(target_os = "macos", feature = "secure-enclave"))]
            StoredSigner::SecureEnclave(key) => key.try_sign(message, context),
            #[cfg(not(all(target_os = "macos", feature = "secure-enclave")))]
            StoredSigner::SecureEnclave(_) => Err(SignError::Signing(ENCLAVE_UNAVAILABLE)),
            #[cfg(feature = "yubikey")]
            StoredSigner::YubiKey { vk, serial, slot } => {
                yubikey::sign(vk, *serial, *slot, message, context)
            }
            #[cfg(not(feature = "yubikey"))]
            StoredSigner::YubiKey { .. } => Err(SignError::Signing(YUBIKEY_UNAVAILABLE)),
        }
    }
}

#[cfg(not(all(target_os = "macos", feature = "secure-enclave")))]
const ENCLAVE_UNAVAILABLE: &str =
    "Secure Enclave requires a macOS build with the secure-enclave feature";
#[cfg(not(feature = "yubikey"))]
const YUBIKEY_UNAVAILABLE: &str = "YubiKey requires a build with the yubikey feature";

pub(crate) fn generate(
    store: &mut ClientStore<'_>,
    mode: Mode,
    provider: Provider,
) -> Result<Identity> {
    interactive(mode)?;
    match provider {
        #[cfg(all(target_os = "macos", feature = "secure-enclave"))]
        Provider::SecureEnclave => Ok(store.generate_secure_enclave()?),
        #[cfg(not(all(target_os = "macos", feature = "secure-enclave")))]
        Provider::SecureEnclave => Err(Error::local(ENCLAVE_UNAVAILABLE)),
        Provider::YubiKey(token) => enroll_token(store, token, true),
    }
}

pub(crate) fn attach(store: &mut ClientStore<'_>, mode: Mode, token: Token) -> Result<Identity> {
    interactive(mode)?;
    enroll_token(store, token, false)
}

#[cfg(feature = "yubikey")]
fn enroll_token(store: &mut ClientStore<'_>, token: Token, generate: bool) -> Result<Identity> {
    let serial = token.serial.get();
    let slot = token.slot;
    let key = yubikey::key(token, generate).map_err(|e| Error::local(e.to_string()))?;
    let signer = Resolved(&key);
    Ok(if generate {
        store.register_generated_yubikey(&signer, serial, slot)?
    } else {
        store.attach_yubikey(&signer, serial, slot)?
    })
}

#[cfg(not(feature = "yubikey"))]
fn enroll_token(_store: &mut ClientStore<'_>, _token: Token, _generate: bool) -> Result<Identity> {
    Err(Error::local(YUBIKEY_UNAVAILABLE))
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
    fn external_signer_round_trips_after_reopening() {
        use actual_trash::{DecapsulationKey1024, decrypt, encrypt};
        use actual_trash_client::Signers;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let log = SigningKey87::from_seed(&[7; 32]).unwrap();
        let pins = Deployment {
            log: (log.verifying_key(), "https://log.test"),
            witnesses: vec![],
            threshold: 0,
            faults: 0,
        };
        let key = SigningKey87::from_seed(&[8; 32]).unwrap();
        let signer = Device {
            key: &key,
            calls: Cell::new(0),
            fail: Cell::new(false),
        };
        let mut store = ClientStore::create(&path, pins.clone()).unwrap();
        let id = store
            .register_generated_yubikey(&signer, 123, 0x9c)
            .unwrap();
        drop(store);
        let mut store = ClientStore::open(&path, pins).unwrap();
        let stored = store.signer(id).unwrap();
        assert_eq!(Resolved(&stored).verifying_key(), signer.verifying_key());
        let body = b"test message".as_slice();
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
        encrypt(
            &signer,
            &[(peer, dk.encapsulation_key())],
            body,
            &mut encrypted,
        )
        .unwrap();
        let mut plain = Vec::new();
        decrypt(&[(peer, &dk)], &[id], encrypted.as_slice(), &mut plain).unwrap();
        assert_eq!(plain, body);
        assert_eq!(store.revoke_certificate(&signer).unwrap().identity(), id);
        for choice in [Publication::Rotate, Publication::SigningOnly] {
            let raw = store.prepare_publish(&signer, choice).unwrap();
            assert_eq!(store.pending_publish(id).unwrap(), Some(raw));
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
        let key = SigningKey87::from_seed(&[2; 32]).unwrap();
        let mut device = Device {
            key: &log,
            calls: Cell::new(0),
            fail: Cell::new(true),
        };
        assert!(store.attach_yubikey(&device, 123, 0x9c).is_err());
        assert_eq!(device.calls.get(), 0);
        device.key = &key;
        assert!(store.attach_yubikey(&device, 123, 0x9c).is_err());
        assert!(store.client().unwrap().snapshot().own.is_empty());
        device.fail.set(false);
        let id = store.attach_yubikey(&device, 123, 0x9c).unwrap();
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
