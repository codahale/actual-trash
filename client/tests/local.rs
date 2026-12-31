#![forbid(unsafe_code)]

#[cfg(feature = "sync")]
#[path = "../../test-support/client_dir.rs"]
pub mod client_dir;
#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[cfg(feature = "sync")]
pub use key_events::vector;
#[path = "support/local.rs"]
pub mod local;
#[path = "support/store.rs"]
pub mod store;

use actual_trash_client::{
    KeyUse, Messages, Mode, Sender,
    thin::{ClientStore, Error, Publication, StoredSigner},
};
use actual_trash_identity::{SignError, Signer, SigningKey87, VerifyingKey87};
use actual_trash_keys::{Event, Identity, decode_revoke, leaf_hash};
use key_events::{KEYS, certificates};
use std::{assert_matches, cell::Cell, path::Path, process::Command};
use store::{BACKUPS, contact, create, event, owner, pins, reopen};
use tempfile::tempdir;

fn frame(key: &SigningKey87, raw: &[u8]) -> Vec<u8> {
    let event = Event::parse(raw).unwrap().verify().unwrap();
    let mut out = Vec::new();
    actual_trash_messages::encrypt(
        key,
        &[(event.event().identity(), event.encapsulation_key().unwrap())],
        b"body".as_slice(),
        &mut out,
    )
    .unwrap();
    out
}

fn check_frame(store: &ClientStore<'_>, id: Identity, bytes: &[u8], usage: Option<KeyUse>) {
    let messages = Messages::new(store, Mode::Interactive, || Some(110), 30);
    let mut body = Vec::new();
    let result = messages.decrypt(None, bytes, |_| Ok(&mut body));
    if let Some(usage) = usage {
        let report = result.unwrap().report;
        assert_eq!(report.receiver, Some((id, usage)));
        assert_eq!(report, messages.authenticate(None, bytes).unwrap().report);
        assert_eq!(body, b"body");
    } else {
        assert!(result.is_err());
        assert!(body.is_empty());
    }
}

#[test]
fn deleting_the_last_receiver_cannot_restore_signing_before_the_first_audit() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = ClientStore::create(&path, pins()).unwrap();
    let id = store.generate_identity().unwrap();
    let signer = store.signer(id).unwrap();
    let key = signer.software().unwrap();
    let sign = |store: &ClientStore<'_>| {
        Messages::new(store, Mode::Interactive, || Some(110), 30)
            .sign(key, b"file".as_slice())
            .map(|out| out.report.status)
    };
    assert_eq!(sign(&store).unwrap(), Sender::Unchecked);
    store
        .prepare_publish(key, Publication::SigningOnly)
        .unwrap();
    let mut store = reopen(&path);
    assert_eq!(sign(&store).unwrap(), Sender::Unchecked);

    let raw = store.prepare_publish(key, Publication::Rotate).unwrap();
    let mut store = reopen(&path);
    let restricted = |store: &ClientStore<'_>| {
        assert_matches!(
            sign(store),
            Err(actual_trash_client::Error::Policy(Error::Restricted))
        );
    };
    restricted(&store);
    store
        .discard_receiver(id, &local::public(&raw).unwrap())
        .unwrap();
    restricted(&store);
    let mut store = reopen(&path);
    assert!(store.owners()[&id].receiver_keys().next().is_none());
    restricted(&store);
    store
        .prepare_publish(key, Publication::SigningOnly)
        .unwrap();
    restricted(&reopen(&path));
}

#[test]
fn pending_keys_decrypt_independently_and_only_the_discarded_retry_stops() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = ClientStore::create(&path, pins()).unwrap();
    let id = store.generate_identity().unwrap();
    let signer = store.signer(id).unwrap();
    let key = signer.software().unwrap();
    let one = store.prepare_publish(key, Publication::Rotate).unwrap();
    let two = store.prepare_publish(key, Publication::Rotate).unwrap();
    let third = store
        .prepare_publish(key, Publication::SigningOnly)
        .unwrap();
    let first = frame(key, &one);
    let second = frame(key, &two);
    let backup = store.export_authorizations(id).unwrap();
    drop(store);
    let mut store = reopen(&path);
    for raw in [&one, &two, &third] {
        let hash = leaf_hash(raw);
        let progress = store.publication(id, hash).unwrap();
        assert!(progress.flags.authorized);
        assert!(!progress.flags.included && !progress.flags.effective);
        assert!(!progress.current && !progress.confirmed);
        assert_eq!(store.retry(id, hash).unwrap(), *raw);
    }
    check_frame(&store, id, &first, Some(KeyUse::Pending));
    check_frame(&store, id, &second, Some(KeyUse::Pending));
    assert_eq!(store.set_retention(id, 0).unwrap(), 0);
    store
        .discard_receiver(id, &local::public(&one).unwrap())
        .unwrap();
    let store = reopen(&path);
    check_frame(&store, id, &first, None);
    check_frame(&store, id, &second, Some(KeyUse::Pending));
    assert_matches!(
        store.retry(id, leaf_hash(&one)),
        Err(Error::NoPendingPublication)
    );
    assert_eq!(store.retry(id, leaf_hash(&two)).unwrap(), two);
    assert_eq!(store.retry(id, leaf_hash(&third)).unwrap(), third);
    assert_eq!(store.export_authorizations(id).unwrap(), backup);
}

#[test]
fn generating_an_offline_certificate_does_not_activate_it() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = ClientStore::create(&path, pins()).unwrap();
    let a = store.generate_identity().unwrap();
    let b = store.generate_identity().unwrap();
    assert_ne!(a, b);
    let first = store.signer(a).unwrap();
    let key = first.software().unwrap();
    let cert = store.revoke_certificate(key).unwrap();
    assert_eq!(decode_revoke(&cert.encode()).unwrap(), cert);
    assert_eq!(cert.identity(), a);
    let raw = store
        .prepare_publish(key, Publication::SigningOnly)
        .unwrap();
    let hash = leaf_hash(&raw);
    assert!(local::public(&raw).is_none());
    let mut store = reopen(&path);
    assert_matches!(
        store.activate_revoke(b, cert.as_bytes()),
        Err(Error::KeyMismatch)
    );
    assert_eq!(store.resolve_sender(a), Sender::Unchecked);
    assert_eq!(store.retry(a, hash).unwrap(), raw);
    store.activate_revoke(a, cert.as_bytes()).unwrap();
    let mut store = reopen(&path);
    assert_matches!(
        store.prepare_publish(key, Publication::Rotate),
        Err(Error::Revoked)
    );
    assert_matches!(store.retry(a, hash), Err(Error::Revoked));
    assert!(store.publication(a, hash).unwrap().flags.authorized);
    assert_eq!(store.revoke(key).unwrap(), cert.as_bytes());
    let view = Messages::new(&store, Mode::Interactive, || None, 0);
    assert!(view.sign(key, std::io::empty()).is_err());
    assert!(
        view.sign(
            store.signer(b).unwrap().software().unwrap(),
            std::io::empty()
        )
        .is_ok()
    );
}

#[test]
fn nicknames_are_exact_and_bound_to_one_shared_record() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    for name in ["", "\n", "a\0b", "x ", " y", "a\tb"] {
        assert_matches!(
            store.pin_contact(name, contact()),
            Err(Error::InvalidNickname)
        );
    }
    let name = String::from_utf8(store::LOCAL.bytes_vec("nickname")).unwrap();
    store.pin_contact(&name, contact()).unwrap();
    store.pin_contact("alice", contact()).unwrap();
    store.pin_contact("alice", contact()).unwrap();
    store.pin_contact("Alice", owner()).unwrap();
    assert_matches!(
        store.pin_contact("alice", owner()),
        Err(Error::ContactConflict)
    );
    assert_matches!(
        store.remove_contact("alice", owner()),
        Err(Error::ContactConflict)
    );
    let mut other = reopen(&path);
    assert_eq!(other.contacts().len(), 3);
    store.remove_contact("alice", contact()).unwrap();
    assert_matches!(other.pin_contact("alice", owner()), Err(Error::Stale));
    let store = reopen(&path);
    assert!(!store.contacts().contains_key("alice"));
    assert_eq!(store.contacts()["Alice"], owner());
    assert_eq!(store.contacts()[&name], contact());
    assert!(store.contact(contact()).unwrap().size.is_none());
}

#[test]
fn restore_original_hashes_in_canonical_order_without_clearing_recovery() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    assert_eq!(
        store.export_authorizations(owner()).unwrap(),
        BACKUPS.bytes_vec("empty")
    );
    for name in ["unordered", "duplicate"] {
        assert_matches!(
            store.import_authorizations(owner(), &BACKUPS.bytes_vec(name)),
            Err(Error::InvalidBackup)
        );
    }
    assert_matches!(
        store.import_authorizations(contact(), &BACKUPS.bytes_vec("initial")),
        Err(Error::InvalidBackup)
    );
    for (name, added) in [("initial", 1), ("both", 1), ("initial", 0)] {
        assert_eq!(
            store
                .import_authorizations(owner(), &BACKUPS.bytes_vec(name))
                .unwrap(),
            added
        );
    }
    let mut store = reopen(&path);
    assert!(matches!(
        store.signer(owner()),
        Err(Error::MissingSigningKey)
    ));
    assert_eq!(
        store.import_identity(&KEYS.bytes("mldsa_seed")).unwrap(),
        owner()
    );
    let own = &store.owners()[&owner()];
    assert!(own.restricted() && own.recovery);
    assert!(own.unresolved.is_empty() && own.audit.size.is_none());
    assert_eq!(
        store.export_authorizations(owner()).unwrap(),
        BACKUPS.bytes_vec("both")
    );
    let key = store.signer(owner()).unwrap();
    assert_matches!(
        store.prepare_publish(key.software().unwrap(), Publication::Rotate),
        Err(Error::Restricted)
    );
    assert_eq!(store.import_revoke(event(3)).unwrap(), owner());
    assert_eq!(
        reopen(&path).export_authorizations(owner()).unwrap(),
        BACKUPS.bytes_vec("both")
    );
}

#[test]
fn local_record_controls() {
    for mode in 0..20 {
        local::check_records(&[mode, 255, 0]);
    }
    local::check_records(&[19, 0x9c]);
    local::check_records(&[18]);
    for length in [65_536, 65_537] {
        let mut input = vec![18];
        input.resize(length + 1, 42);
        local::check_records(&input);
    }
    for mode in 0..8 {
        local::check_authorizations(mode, &[1, 99, 1]);
    }
}

#[test]
fn hardware_bindings_are_exclusive_and_preserve_history() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    store
        .import_authorizations(owner(), &BACKUPS.bytes_vec("initial"))
        .unwrap();
    let key = SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap();
    for name in ["log_seed", "w0_seed"] {
        let operator = SigningKey87::from_seed(&certificates::DATA.bytes(name)).unwrap();
        assert_matches!(
            store.attach_yubikey(&operator, u32::MAX, 0x9c),
            Err(Error::OperatorKey)
        );
    }
    for (serial, slot) in [(0, 0x9c), (42, 0xf9)] {
        assert_matches!(
            store.attach_yubikey(&key, serial, slot),
            Err(Error::InvalidHardwareKey)
        );
    }
    for _ in 0..2 {
        assert_eq!(store.attach_yubikey(&key, u32::MAX, 0x9c).unwrap(), owner());
    }
    assert_matches!(
        store.attach_yubikey(&key, 42, 0x9c),
        Err(Error::SigningKeyConflict)
    );
    assert_matches!(
        store.import_identity(&KEYS.bytes("mldsa_seed")),
        Err(Error::SigningKeyConflict)
    );
    let store = reopen(&path);
    assert_eq!(
        store.export_authorizations(owner()).unwrap(),
        BACKUPS.bytes_vec("initial")
    );
    assert!(store.owners()[&owner()].restricted());
    let signer = store.signer(owner()).unwrap();
    assert!(matches!(signer.software(), Err(Error::MissingSigningKey)));
    let StoredSigner::YubiKey { vk, serial, slot } = signer else {
        panic!()
    };
    assert_eq!(vk.as_ref(), key.verifying_key());
    assert_eq!((serial, slot), (u32::MAX, 0x9c));
    let mut software = ClientStore::create(dir.path().join("other"), pins()).unwrap();
    software.import_identity(&KEYS.bytes("mldsa_seed")).unwrap();
    assert_matches!(
        software.attach_yubikey(&key, 42, 0x9c),
        Err(Error::SigningKeyConflict)
    );
}

#[test]
fn signer_cannot_switch_keys_after_owner_checks() {
    struct Device {
        first: SigningKey87,
        other: SigningKey87,
        queried: Cell<bool>,
    }
    impl Signer for Device {
        fn verifying_key(&self) -> &VerifyingKey87 {
            if self.queried.replace(true) {
                self.other.verifying_key()
            } else {
                self.first.verifying_key()
            }
        }
        fn try_sign(
            &self,
            message: &[u8],
            context: &[u8],
        ) -> Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>, SignError> {
            self.other.try_sign(message, context)
        }
    }
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = ClientStore::create(&path, pins()).unwrap();
    let device = Device {
        first: SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap(),
        other: SigningKey87::from_seed(&[99; 32]).unwrap(),
        queried: Cell::new(false),
    };
    for key in [&device.first, &device.other] {
        store.register_generated_yubikey(key, 42, 0x9c).unwrap();
    }
    assert!(store.revoke_certificate(&device).is_err());
    device.queried.set(false);
    assert!(
        store
            .prepare_publish(&device, Publication::SigningOnly)
            .is_err()
    );
    assert!(
        reopen(&path)
            .owners()
            .values()
            .all(|o| o.publications.is_empty())
    );
}

#[test]
fn concurrent_change_during_signing_aborts_enrollment_and_publication() {
    struct Device<'a>(&'a Path, SigningKey87);
    impl Signer for Device<'_> {
        fn verifying_key(&self) -> &VerifyingKey87 {
            self.1.verifying_key()
        }
        fn try_sign(
            &self,
            message: &[u8],
            context: &[u8],
        ) -> Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>, SignError> {
            reopen(self.0).pin_contact("changed", contact()).unwrap();
            self.1.try_sign(message, context)
        }
    }
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = ClientStore::create(&path, pins()).unwrap();
    let device = Device(
        &path,
        SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap(),
    );
    assert_matches!(
        store.register_generated_yubikey(&device, 42, 0x9c),
        Err(Error::Stale)
    );
    let mut store = reopen(&path);
    assert!(store.owners().is_empty());
    store
        .register_generated_yubikey(&device.1, 42, 0x9c)
        .unwrap();
    assert_matches!(
        store.prepare_publish(&device, Publication::Rotate),
        Err(Error::Stale)
    );
    let store = reopen(&path);
    assert!(store.retry_hashes(owner()).unwrap().is_empty());
    assert!(store.owners()[&owner()].publications.is_empty());
    assert_eq!(store.owners()[&owner()].receiver_keys().count(), 0);
}

#[test]
fn recover_private_keys_after_exit() {
    const CHILD: &str = "ACTUAL_TRASH_LOCAL_TEST_CHILD";
    if let Some(path) = std::env::var_os(CHILD) {
        let mut store = ClientStore::create(path, pins()).unwrap();
        let id = store.generate_identity().unwrap();
        let stored = store.signer(id).unwrap();
        store
            .prepare_publish(stored.software().unwrap(), Publication::Rotate)
            .unwrap();
        std::process::exit(73);
    }
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "recover_private_keys_after_exit"])
        .env(CHILD, &path)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(73));
    let store = reopen(&path);
    let (&id, own) = store.owners().first_key_value().unwrap();
    let (&hash, flags) = own.publications.first_key_value().unwrap();
    assert!(flags.authorized && !flags.included);
    let stored = store.signer(id).unwrap();
    let bytes = frame(stored.software().unwrap(), &store.retry(id, hash).unwrap());
    check_frame(&store, id, &bytes, Some(KeyUse::Pending));
}

#[cfg(feature = "sync")]
#[tokio::test]
async fn audited_receiver_rotation_retirement_pruning_and_revocation() {
    use actual_trash_client::thin::{Network, Selection, Status};
    use actual_trash_keys::DecapsulationKey1024;
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let directory = client_dir::Directory::new().await;
    let deployment = store::deployment(&directory.url);
    let network = Network::new(&deployment, &[]).unwrap();
    let mut store = ClientStore::create(&path, deployment.clone()).unwrap();
    let id = store.import_identity(&KEYS.bytes("mldsa_seed")).unwrap();
    let signer = store.signer(id).unwrap();
    let key = signer.software().unwrap();
    let hashes = [0, 1, 2].map(|i| leaf_hash(event(i)));
    assert_eq!(hashes.as_flattened(), store::LOCAL.bytes_vec("authorized"));
    let mut sorted = hashes;
    sorted.sort_unstable();
    let original = local::backup(sorted);
    assert_eq!(store.import_authorizations(id, &original).unwrap(), 3);
    let frames = [0, 1].map(|i| frame(key, event(i)));
    let secrets = [0, 1]
        .map(|i| DecapsulationKey1024::from_seed(&KEYS.bytes(&format!("kem_seed_{i}"))).unwrap());
    for i in 0..3 {
        directory.set_size(i + 1);
        let report = store
            .refresh(&network, 0, Selection::Owner(id), || Some(100), |_| {})
            .await
            .unwrap();
        assert_eq!(report.audits[0].status, Status::Verified);
        assert!(report.audits[0].unknown.is_empty());
        assert_eq!(report.audits[0].missing_receiver, i < 2);
        assert_eq!(store.resolve_sender(id), Sender::Valid);
        for (j, &hash) in hashes.iter().enumerate() {
            let c = store.publication(id, hash).unwrap();
            assert!(c.flags.authorized);
            assert_eq!(c.flags.included, j <= i);
            assert_eq!(c.flags.effective, j <= i);
            assert_eq!(c.current, j == i);
            assert_eq!(c.confirmed, j == i);
        }
        if i < 2 {
            assert_matches!(
                store.import_receiver(id, &secrets[1 - i]),
                Err(Error::KeyMismatch)
            );
            store.import_receiver(id, &secrets[i]).unwrap();
        }
        store = ClientStore::open(&path, deployment.clone()).unwrap();
        for (j, frame) in frames.iter().enumerate().take(i + 1) {
            check_frame(
                &store,
                id,
                frame,
                Some(if i == j {
                    KeyUse::Current
                } else {
                    KeyUse::Retired
                }),
            );
        }
    }
    assert_eq!(store.set_retention(id, 1).unwrap(), 1);
    let mut store = ClientStore::open(&path, deployment.clone()).unwrap();
    check_frame(&store, id, &frames[0], None);
    check_frame(&store, id, &frames[1], Some(KeyUse::Retired));
    assert_eq!(store.prune_retired(id).unwrap(), 1);
    assert_eq!(store.export_authorizations(id).unwrap(), original);
    directory.set_size(4);
    store
        .refresh(&network, 0, Selection::Owner(id), || Some(110), |_| {})
        .await
        .unwrap();
    let store = ClientStore::open(&path, deployment).unwrap();
    assert_eq!(store.revocation(id), Some(event(3)));
    assert_eq!(store.logged_revocation(id), Some(leaf_hash(event(3))));
    assert_eq!(store.resolve_sender(id), Sender::Revoked);
    assert!(store.publication(id, hashes[2]).unwrap().flags.effective);
    assert!(!store.publication(id, hashes[2]).unwrap().confirmed);
}
