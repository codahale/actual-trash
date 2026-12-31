//! Device access is deferred until the protocol has accepted the operation.
use crate::{
    Error, Result,
    args::{Provider, Token},
};
use actual_trash_client::{
    Mode,
    thin::{ClientStore, Error as StoreError, StoredSigner},
};
use actual_trash_identity::{Identity, SignError, Signer, SigningKey87, VerifyingKey87};

pub(crate) mod prompt;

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

pub(crate) fn requires_approval(key: &StoredSigner) -> bool {
    !matches!(key, StoredSigner::Software(_))
}

pub(crate) fn resolve(
    key: &StoredSigner,
    mode: Mode,
    _reason: impl FnOnce() -> String,
) -> Result<impl Signer + '_> {
    if requires_approval(key) {
        interactive(mode)?;
    }
    match key {
        StoredSigner::Software(sk) => Ok(Resolved::Software(sk)),
        #[cfg(all(target_os = "macos", feature = "secure-enclave"))]
        StoredSigner::SecureEnclave(key) => {
            let id = Identity::from(key.verifying_key()).to_string();
            let reason = format!("{} (key {})", _reason(), &id[..prompt::ID_PREFIX]);
            Ok(Resolved::SecureEnclave { key, reason })
        }
        #[cfg(not(all(target_os = "macos", feature = "secure-enclave")))]
        StoredSigner::SecureEnclave(_) => Err(Error::local(ENCLAVE_UNAVAILABLE)),
        #[cfg(feature = "yubikey")]
        StoredSigner::YubiKey { vk, serial, slot } => Ok(Resolved::YubiKey {
            vk,
            serial: *serial,
            slot: *slot,
        }),
        #[cfg(not(feature = "yubikey"))]
        StoredSigner::YubiKey { .. } => Err(Error::local(YUBIKEY_UNAVAILABLE)),
    }
}

enum Resolved<'a> {
    Software(&'a SigningKey87),
    #[cfg(all(target_os = "macos", feature = "secure-enclave"))]
    SecureEnclave {
        key: &'a actual_trash_client::thin::SecureEnclaveKey,
        reason: String,
    },
    #[cfg(feature = "yubikey")]
    YubiKey {
        vk: &'a VerifyingKey87,
        serial: u32,
        slot: u8,
    },
}

#[cfg(all(target_os = "macos", feature = "secure-enclave"))]
fn announce(reason: &str) {
    use std::io::{self, IsTerminal};
    // Don't add file or contact names to redirected diagnostics.
    if io::stderr().is_terminal() {
        eprintln!("Secure Enclave request: {reason}");
    }
}

impl Signer for Resolved<'_> {
    fn verifying_key(&self) -> &VerifyingKey87 {
        match self {
            Self::Software(sk) => sk.verifying_key(),
            #[cfg(feature = "yubikey")]
            Self::YubiKey { vk, .. } => vk,
            #[cfg(all(target_os = "macos", feature = "secure-enclave"))]
            Self::SecureEnclave { key, .. } => key.verifying_key(),
        }
    }

    fn try_sign(&self, message: &[u8], context: &[u8]) -> DeviceResult<Signature> {
        match self {
            Self::Software(sk) => sk.try_sign(message, context),
            #[cfg(all(target_os = "macos", feature = "secure-enclave"))]
            Self::SecureEnclave { key, reason } => {
                announce(reason);
                key.signer(reason).try_sign(message, context)
            }
            #[cfg(feature = "yubikey")]
            Self::YubiKey { vk, serial, slot } => {
                yubikey::sign(vk, *serial, *slot, message, context)
            }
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
        Provider::SecureEnclave => {
            announce(actual_trash_client::thin::SecureEnclaveKey::ENROLLMENT_REASON);
            Ok(store.generate_secure_enclave()?)
        }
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
    let vk = yubikey::key(serial, slot, generate).map_err(|e| Error::local(e.to_string()))?;
    let signer = Resolved::YubiKey {
        vk: &vk,
        serial,
        slot,
    };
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
    use actual_trash_client::{
        Messages,
        thin::{Deployment, Publication},
    };
    use actual_trash_keys::leaf_hash;
    use std::{cell::Cell, sync::LazyLock};

    fn deployment(log: &SigningKey87) -> Deployment<'_> {
        static WITNESS: LazyLock<SigningKey87> =
            LazyLock::new(|| SigningKey87::from_seed(&[99; 32]).unwrap());
        Deployment {
            log: (log.verifying_key(), "https://log.test"),
            witnesses: vec![WITNESS.verifying_key()],
            threshold: 1,
            faults: 0,
            directories: vec!["https://directory.test"],
        }
    }

    struct Device<'a> {
        key: &'a SigningKey87,
        calls: Cell<usize>,
        reply: Cell<Reply>,
    }

    #[derive(Clone, Copy)]
    enum Reply {
        Sign,
        Invalid,
        Refuse(&'static str),
    }

    impl Signer for Device<'_> {
        fn verifying_key(&self) -> &VerifyingKey87 {
            self.key.verifying_key()
        }

        fn try_sign(&self, message: &[u8], context: &[u8]) -> DeviceResult<Signature> {
            self.calls.set(self.calls.get() + 1);
            match self.reply.get() {
                Reply::Sign => self.key.try_sign(message, context),
                Reply::Invalid => Ok(Box::new([0; VerifyingKey87::SIGNATURE_SIZE])),
                Reply::Refuse(reason) => Err(SignError::Signing(reason)),
            }
        }
    }

    #[test]
    fn software_resolution_skips_prompt_text() {
        let stored = StoredSigner::Software(Box::new(SigningKey87::from_seed(&[1; 32]).unwrap()));
        assert!(!requires_approval(&stored));
        let signer = resolve(&stored, Mode::Automated, || {
            panic!("unexpected prompt text")
        })
        .unwrap();
        assert_eq!(
            signer.verifying_key(),
            stored.software().unwrap().verifying_key()
        );
    }

    #[test]
    fn hardware_encryption_withholds_the_entire_pipe_until_approval() {
        use crate::files::write_pipe;
        use actual_trash_messages::{DecapsulationKey1024, decrypt, encrypt};

        let key = SigningKey87::from_seed(&[1; 32]).unwrap();
        let device = Device {
            key: &key,
            calls: Cell::new(0),
            reply: Cell::new(Reply::Refuse("canceled")),
        };
        let stored = StoredSigner::YubiKey {
            vk: Box::new(key.verifying_key().clone()),
            serial: 123,
            slot: 0x9c,
        };
        let id = Identity::from(key.verifying_key());
        let dk = DecapsulationKey1024::from_seed(&[2; 64]).unwrap();
        let body = vec![42; 64 * 1024];
        let send = |sink: &mut Vec<u8>| {
            write_pipe(sink, requires_approval(&stored), |out| {
                encrypt(
                    &device,
                    &[(id, dk.encapsulation_key())],
                    body.as_slice(),
                    out,
                )
                .map_err(actual_trash_client::Error::from)?;
                Ok(())
            })
        };
        let mut ciphertext = Vec::new();
        let Error(code, reason) = send(&mut ciphertext).unwrap_err();
        assert_eq!((code, reason.as_str()), (1, "canceled"));
        assert!(ciphertext.is_empty());
        device.reply.set(Reply::Sign);
        send(&mut ciphertext).unwrap();
        let mut plain = Vec::new();
        decrypt(&[(id, &dk)], &[id], ciphertext.as_slice(), &mut plain).unwrap();
        assert_eq!(plain, body);
        assert_eq!(device.calls.get(), 2);
    }

    #[test]
    fn external_signer_round_trips_after_reopening() {
        use actual_trash_client::Signers;
        use actual_trash_messages::{DecapsulationKey1024, decrypt, encrypt};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.store");
        let log = SigningKey87::from_seed(&[7; 32]).unwrap();
        let pins = deployment(&log);
        let key = SigningKey87::from_seed(&[8; 32]).unwrap();
        let signer = Device {
            key: &key,
            calls: Cell::new(0),
            reply: Cell::new(Reply::Sign),
        };
        let mut store = ClientStore::create(&path, pins.clone()).unwrap();
        let id = store
            .register_generated_yubikey(&signer, 123, 0x9c)
            .unwrap();
        drop(store);
        let mut store = ClientStore::open(&path, pins).unwrap();
        let stored = store.signer(id).unwrap();
        let StoredSigner::YubiKey { vk, .. } = &stored else {
            panic!("expected a YubiKey")
        };
        assert_eq!(vk.as_ref(), signer.verifying_key());
        let resolved = resolve(&stored, Mode::Interactive, || {
            panic!("unexpected prompt text")
        });
        if cfg!(feature = "yubikey") {
            assert_eq!(resolved.unwrap().verifying_key(), signer.verifying_key());
        } else {
            assert!(resolved.is_err());
        }
        let body = b"test message".as_slice();
        let view = Messages::new(&store, Mode::Interactive, || Some(0), 0);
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
            assert_eq!(store.retry(id, leaf_hash(&raw)).unwrap(), raw);
        }
        assert_eq!(store.retry_hashes(id).unwrap().len(), 2);
    }

    #[test]
    fn enrollment_and_publication_require_valid_signatures() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client");
        let log = SigningKey87::from_seed(&[1; 32]).unwrap();
        let pins = deployment(&log);
        let mut store = ClientStore::create(&path, pins.clone()).unwrap();
        let key = SigningKey87::from_seed(&[2; 32]).unwrap();
        let mut device = Device {
            key: &log,
            calls: Cell::new(0),
            reply: Cell::new(Reply::Invalid),
        };
        assert!(store.attach_yubikey(&device, 123, 0x9c).is_err());
        assert_eq!(device.calls.get(), 0);
        device.key = &key;
        assert!(store.attach_yubikey(&device, 123, 0x9c).is_err());
        assert!(store.owners().is_empty());
        device.reply.set(Reply::Sign);
        let id = store
            .register_generated_yubikey(&device, 123, 0x9c)
            .unwrap();
        assert_eq!(
            description(&store, id).unwrap(),
            "yubikey serial=123 slot=9c"
        );
        assert!(resolve(&store.signer(id).unwrap(), Mode::Automated, || panic!()).is_err());
        assert!(generate(&mut store, Mode::Automated, Provider::SecureEnclave).is_err());
        let cert = store.revoke_certificate(&device).unwrap();
        assert_eq!(cert.identity(), id);
        let raw = store.prepare_publish(&device, Publication::Rotate).unwrap();
        device.reply.set(Reply::Invalid);
        assert!(store.revoke_certificate(&device).is_err());
        assert!(
            store
                .prepare_publish(&device, Publication::SigningOnly)
                .is_err()
        );
        drop(store);
        let store = ClientStore::open(path, pins).unwrap();
        assert_eq!(store.retry(id, leaf_hash(&raw)).unwrap(), raw);
        assert_eq!(store.owners()[&id].receiver_keys().count(), 1);
        assert_eq!(device.calls.get(), 6);
    }

    #[test]
    fn refusal_preserves_outputs_and_pending_publication() {
        let dir = tempfile::tempdir().unwrap();
        let log = SigningKey87::from_seed(&[1; 32]).unwrap();
        let pins = deployment(&log);
        let path = dir.path().join("client.store");
        let mut store = ClientStore::create(&path, pins.clone()).unwrap();
        let key = SigningKey87::from_seed(&[2; 32]).unwrap();
        let canceled = "Secure Enclave authentication canceled";
        let device = Device {
            key: &key,
            calls: Cell::new(0),
            reply: Cell::new(Reply::Refuse(canceled)),
        };
        let error = store
            .register_generated_yubikey(&device, 123, 0x9c)
            .unwrap_err();
        std::assert_matches!(error, StoreError::Signing(reason) if reason == canceled);
        assert!(store.owners().is_empty());
        device.reply.set(Reply::Sign);
        let id = store
            .register_generated_yubikey(&device, 123, 0x9c)
            .unwrap();
        let output = dir.path().join("signature");
        let failures = [
            canceled,
            "Secure Enclave authentication interrupted",
            "Secure Enclave authentication failed",
            "Secure Enclave signing did not complete",
        ];
        // Before the first audit, only a signing-only identity can sign files.
        for reason in failures {
            device.reply.set(Reply::Refuse(reason));
            let messages = Messages::new(&store, Mode::Interactive, || Some(0), 0);
            let Error(code, message) = crate::files::output(&output, false, |out| {
                Ok(messages
                    .sign_indexed(&device, b"input".as_slice(), out)?
                    .report)
            })
            .unwrap_err();
            assert_eq!(code, 1);
            assert_eq!(message, reason);
            assert!(!output.exists());
        }
        device.reply.set(Reply::Sign);
        let pending = store.prepare_publish(&device, Publication::Rotate).unwrap();
        let auth = store.export_authorizations(id).unwrap();
        for reason in failures {
            device.reply.set(Reply::Refuse(reason));
            let Error(code, message) = store
                .prepare_publish(&device, Publication::SigningOnly)
                .unwrap_err()
                .into();
            assert_eq!(code, 1);
            assert_eq!(message, reason);
        }
        assert_eq!(device.calls.get(), 11); // Enrollment twice, Publish, two refusals per error.
        drop(store);
        let store = ClientStore::open(path, pins).unwrap();
        assert_eq!(store.retry(id, leaf_hash(&pending)).unwrap(), pending);
        assert_eq!(store.export_authorizations(id).unwrap(), auth);
        assert_eq!(store.owners()[&id].receiver_keys().count(), 1);
    }
}
