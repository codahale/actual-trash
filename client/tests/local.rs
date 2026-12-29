#![cfg(feature = "store")]
#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[path = "support/local.rs"]
pub mod local;
#[path = "support/store.rs"]
pub mod store;

use actual_trash_client::{
    KeyUse, Mode, Signers,
    store::{ClientStore, Error, Publication, StoredSigner},
};
use actual_trash_keys::{Event, Identity, client, decode_revoke, leaf_hash};
use actual_trash_messages::DecapsulationKey1024;
use key_events::KEYS;
use local::{
    KEYS_LOCAL, LOCAL, config, confirm, contact, create, event, owner, prepare, reopen, roles,
};
use rusqlite::Connection;
use std::{path::Path, process::Command};
use tempfile::tempdir;

fn check_frame(store: &ClientStore<'_>, ciphertext: &[u8], usage: Option<KeyUse>) {
    let local = store.local().unwrap();
    let view = local.messages(Mode::Interactive, 12, 10);
    let mut plain = Vec::new();
    let result = view.decrypt(ciphertext, &mut plain);
    if let Some(usage) = usage {
        assert_eq!(result.unwrap().report.receiver, Some((owner(), usage)));
        assert_eq!(plain, b"delayed");
    } else {
        assert!(result.is_err());
        assert!(plain.is_empty());
    }
}

#[test]
fn discarded_pending_key_cannot_be_retried_or_promoted() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("local");
    let mut store = create(&path);
    prepare(&mut store, 0).unwrap();
    confirm(&mut store, 0).unwrap();
    prepare(&mut store, 1).unwrap();
    let ek = KEYS_LOCAL[1].encapsulation_key();
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE TRIGGER stop BEFORE UPDATE OF pending ON owners BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    assert!(matches!(
        store.discard_receiver(owner(), ek),
        Err(Error::Sql(_))
    ));
    assert_eq!(roles(&store), [2, 1]);
    assert!(store.pending_publish(owner()).unwrap().is_some());
    db.execute_batch("DROP TRIGGER stop").unwrap();
    store.discard_receiver(owner(), ek).unwrap();
    drop(store);
    let mut store = reopen(&path);
    assert_eq!(roles(&store), [2, 0]);
    assert!(store.pending_publish(owner()).unwrap().is_none());
    // The log might already have accepted the discarded publication.
    let mut log = key_events::log::Log::default();
    log.append(event(0));
    log.append(event(1));
    let report = store
        .ingest(&LOCAL.bytes_vec("checkpoint_2"), 11, |round| {
            key_events::client::stream(round.checks(None)?.verify(|_| None)?, &log, 669)
        })
        .unwrap();
    assert!(report.confirmed.is_empty());
    assert!(report.own_alerts.contains(&owner()));
    let own = &store.client().unwrap().snapshot().own[&owner()];
    assert!(own.authorized.contains(&leaf_hash(event(1))));
    assert!(own.unreviewed.is_empty());
    assert_eq!(roles(&store), [2, 0]);
    prepare(&mut store, 2).unwrap();
    confirm(&mut store, 2).unwrap();
    assert_eq!(roles(&store), [3, 0]);
    store
        .discard_receiver(owner(), KEYS_LOCAL[0].encapsulation_key())
        .unwrap();
    assert_eq!(roles(&reopen(&path)), [0, 0]);
}

#[test]
fn discard_active_preserves_pending_rotation() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("local");
    let mut store = create(&path);
    prepare(&mut store, 0).unwrap();
    confirm(&mut store, 0).unwrap();
    prepare(&mut store, 1).unwrap();
    store
        .discard_receiver(owner(), KEYS_LOCAL[0].encapsulation_key())
        .unwrap();
    drop(store);
    let mut store = reopen(&path);
    assert_eq!(roles(&store), [0, 1]);
    assert_eq!(
        store.pending_publish(owner()).unwrap().as_deref(),
        Some(event(1))
    );
    confirm(&mut store, 1).unwrap();
    assert_eq!(roles(&store), [0, 2]);
}

#[test]
fn reference_restarts_keep_only_selected_receivers() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("local");
    let mut store = create(&path);
    let name = String::from_utf8(LOCAL.bytes_vec("nickname")).unwrap();
    store.pin_contact(&name, contact()).unwrap();
    let mut frames = [Vec::new(), Vec::new()];
    for i in 0..3 {
        let n = i + 1;
        prepare(&mut store, i).unwrap();
        drop(store);
        store = reopen(&path);
        assert_eq!(roles(&store), LOCAL.bytes(&format!("before_{n}")));
        assert_eq!(
            store.pending_publish(owner()).unwrap().as_deref(),
            Some(event(i))
        );
        if let Some(frame) = frames.get_mut(i) {
            let local = store.local().unwrap();
            // A remote sender may have seen this key before local confirmation.
            actual_trash_messages::encrypt(
                local.signer(owner()).unwrap().software().unwrap(),
                &[(owner(), KEYS_LOCAL[i].encapsulation_key())],
                b"delayed".as_slice(),
                &mut *frame,
            )
            .unwrap();
            check_frame(&store, frame, Some(KeyUse::Pending));
        }
        confirm(&mut store, i).unwrap();
        drop(store);
        store = reopen(&path);
        assert_eq!(roles(&store), LOCAL.bytes(&format!("after_{n}")));
        assert!(store.pending_publish(owner()).unwrap().is_none());
        for (j, frame) in frames.iter().enumerate().take(n) {
            check_frame(
                &store,
                frame,
                Some(if j == i {
                    KeyUse::Active
                } else {
                    KeyUse::Retired
                }),
            );
        }
    }
    // Both retained keys still decrypt, but neither can be imported as current.
    for key in &*KEYS_LOCAL {
        assert!(matches!(
            store.import_receiver(owner(), key),
            Err(Error::KeyMismatch)
        ));
    }
    let hashes = LOCAL.bytes_vec("authorized");
    let own = &store.client().unwrap().snapshot().own[&owner()];
    assert_eq!(own.authorized.len(), 3);
    for hash in hashes.as_chunks::<64>().0 {
        assert!(own.authorized.contains(hash));
    }
    assert_eq!(store.set_retention(owner(), 1).unwrap(), 1);
    drop(store);
    let mut store = reopen(&path);
    assert_eq!(roles(&store), LOCAL.bytes("pruned"));
    check_frame(&store, &frames[0], None);
    check_frame(&store, &frames[1], Some(KeyUse::Retired));
    assert_eq!(store.prune_retired(owner()).unwrap(), 1);
    drop(store);
    let store = reopen(&path);
    assert_eq!(store.retention(owner()).unwrap(), 1);
    check_frame(&store, &frames[1], None);
    let local = store.local().unwrap();
    assert_eq!(local.contacts()[&name], contact());
    let messages = local.messages(Mode::Interactive, 12, 10);
    let sig = messages
        .sign(
            local.signer(owner()).unwrap().software().unwrap(),
            b"file".as_slice(),
        )
        .unwrap();
    assert_eq!(
        messages
            .verify(Signers::Known, b"file".as_slice(), sig.value.as_slice())
            .unwrap()
            .report
            .signer,
        owner()
    );
}

#[test]
#[cfg(unix)]
fn database_and_wal_are_private_when_created() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let path = dir.path().join("local");
    let _store = create(&path);
    for file in ["local", "local-wal", "local-shm"] {
        let metadata = dir.path().join(file).metadata().unwrap();
        assert_eq!(metadata.permissions().mode() & 0o077, 0);
    }
}

#[test]
fn generate_signing_only_identity_and_export_offline_revocation() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("local");
    let mut store = ClientStore::create(&path, config()).unwrap();
    let a = store.generate_identity().unwrap();
    let b = store.generate_identity().unwrap();
    assert_ne!(a, b);
    let first = store.signer(a).unwrap();
    let second = store.signer(b).unwrap();
    let cert = store.revoke_certificate(first.software().unwrap()).unwrap();
    let encoded = cert.encode();
    assert_eq!(cert.identity(), a);
    assert_eq!(decode_revoke(&encoded).unwrap(), cert);
    let raw = store
        .prepare_publish(first.software().unwrap(), Publication::SigningOnly)
        .unwrap();
    let encrypted = store
        .prepare_publish(second.software().unwrap(), Publication::Rotate)
        .unwrap();
    drop(store);
    let mut store = reopen(&path);
    assert!(!store.client().unwrap().is_revoked(a));
    assert_eq!(store.pending_publish(a).unwrap(), Some(raw.clone()));
    assert_eq!(store.pending_publish(b).unwrap(), Some(encrypted.clone()));
    let verified = |bytes: &[u8]| {
        let event = Event::parse(bytes).unwrap();
        let id = event.identity();
        let ek = event.verify().unwrap().encapsulation_key().cloned();
        (id, ek)
    };
    assert_eq!(verified(&raw), (a, None));
    let (id, ek) = verified(&encrypted);
    assert_eq!(id, b);
    assert_eq!(
        store.local().unwrap().receiver_keys().next(),
        Some((b, &ek.unwrap()))
    );
    assert_eq!(store.import_certificate(&cert).unwrap(), a);
    drop(store);
    let mut store = reopen(&path);
    assert!(matches!(
        store.prepare_publish(first.software().unwrap(), Publication::Rotate),
        Err(Error::Protocol(client::Error::Revoked))
    ));
    assert_eq!(store.pending_publish(a).unwrap(), Some(raw));
    let local = store.local().unwrap();
    let messages = local.messages(Mode::Interactive, 0, 0);
    assert!(
        messages
            .sign(
                local.signer(a).unwrap().software().unwrap(),
                std::io::empty()
            )
            .is_err()
    );
    assert!(
        messages
            .sign(
                local.signer(b).unwrap().software().unwrap(),
                std::io::empty()
            )
            .is_ok()
    );
}

#[test]
fn offline_open_uses_one_generation_and_releases_the_read_transaction() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("local");
    let mut writer = create(&path);
    writer.pin_contact("alice", contact()).unwrap();
    prepare(&mut writer, 0).unwrap();
    ClientStore::with_local(&path, config(), |local| {
        writer.remove_contact("alice", contact()).unwrap();
        let db = Connection::open(&path).unwrap();
        db.busy_timeout(std::time::Duration::ZERO).unwrap();
        let busy: i64 = db
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
            .unwrap();
        assert_eq!(busy, 0);
        assert_eq!(local.contacts()["alice"], contact());
        assert_eq!(
            Identity::from(
                local
                    .signer(owner())
                    .unwrap()
                    .software()
                    .unwrap()
                    .verifying_key()
            ),
            owner()
        );
        assert_eq!(local.receiver_keys().count(), 1);
        assert!(local.client().snapshot().own[&owner()].pending.is_some());
    })
    .unwrap();
    assert!(writer.local().unwrap().contacts().is_empty());
}

#[test]
fn nicknames_are_local_exact_and_generation_checked() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("local");
    let mut store = create(&path);
    for name in ["", "\n", "a\0b", "x ", " y", "a\tb"] {
        assert!(matches!(
            store.pin_contact(name, contact()),
            Err(Error::InvalidNickname)
        ));
    }
    store.pin_contact("alice", contact()).unwrap();
    store.pin_contact("alice", contact()).unwrap();
    store.pin_contact("Alice", owner()).unwrap();
    assert!(matches!(
        store.pin_contact("alice", owner()),
        Err(Error::ContactConflict)
    ));
    assert!(matches!(
        store.remove_contact("alice", owner()),
        Err(Error::ContactConflict)
    ));
    let mut other = reopen(&path);
    assert_eq!(other.local().unwrap().contacts().len(), 2);
    store.remove_contact("alice", contact()).unwrap();
    assert!(matches!(other.local(), Err(Error::Stale)));
    assert!(matches!(
        other.prepare_publish(
            store.signer(owner()).unwrap().software().unwrap(),
            Publication::Rotate
        ),
        Err(Error::Stale)
    ));
    assert!(matches!(
        other.pin_contact("alice", owner()),
        Err(Error::Stale)
    ));
    let local = store.local().unwrap();
    assert!(!local.contacts().contains_key("alice"));
    assert_eq!(local.contacts()["Alice"], owner());
}

#[test]
fn attach_external_keys_without_replacing_public_state() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut old = store::create(&path);
    old.authorize_publish(event(0)).unwrap();
    store::advance(&mut old, 5, 20);
    old.authorize_publish(event(1)).unwrap();
    old.import_revoke(&key_events::client::HISTORY.entries[7])
        .unwrap();
    let public = old.client().unwrap().snapshot().clone();
    drop(old);
    let open = || ClientStore::open(&path, store::pins()).unwrap();
    let mut store = open();
    assert_eq!(store.client().unwrap().snapshot(), &public);
    assert_eq!(roles(&store), [0, 0]);
    assert!(matches!(
        store.signer(owner()),
        Err(Error::MissingSigningKey)
    ));
    store.import_identity(&KEYS.bytes("mldsa_seed")).unwrap();
    for key in &*KEYS_LOCAL {
        store.import_receiver(owner(), key).unwrap();
    }
    drop(store);
    let mut store = open();
    assert_eq!(store.client().unwrap().snapshot(), &public);
    assert_eq!(roles(&store), [2, 1]);
    assert_eq!(
        store.pending_publish(owner()).unwrap().as_deref(),
        Some(event(1))
    );
    assert!(
        store::advance(&mut store, 6, 30)
            .confirmed
            .contains(&owner())
    );
    assert_eq!(roles(&open()), [3, 2]);
}

#[test]
fn publication_and_pruning_are_atomic() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER stop BEFORE UPDATE OF pending ON owners
        BEGIN SELECT RAISE(ABORT,'test'); END;",
    )
    .unwrap();
    assert!(matches!(
        store.prepare_publish(
            store.signer(owner()).unwrap().software().unwrap(),
            Publication::Rotate
        ),
        Err(Error::Sql(_))
    ));
    assert!(
        reopen(&path).client().unwrap().snapshot().own[&owner()]
            .authorized
            .is_empty()
    );
    assert_eq!(roles(&store), [0, 0]);
    db.execute_batch("DROP TRIGGER stop").unwrap();
    prepare(&mut store, 0).unwrap();
    let mut alternate: [u8; 64] = KEYS.bytes("kem_seed_0");
    alternate[63] ^= 1;
    let other = DecapsulationKey1024::from_seed(&alternate).unwrap();
    assert_eq!(other.encapsulation_key(), KEYS_LOCAL[0].encapsulation_key());
    assert!(matches!(
        store.import_receiver(owner(), &other),
        Err(Error::KeyMismatch)
    ));
    confirm(&mut store, 0).unwrap();
    store.set_retention(owner(), 0).unwrap();
    prepare(&mut store, 1).unwrap();
    db.execute_batch(
        "CREATE TRIGGER stop BEFORE DELETE ON receivers
        BEGIN SELECT RAISE(ABORT,'test'); END;",
    )
    .unwrap();
    assert!(matches!(confirm(&mut store, 1), Err(Error::Sql(_))));
    assert_eq!(roles(&store), [2, 1]);
    assert_eq!(roles(&reopen(&path)), [2, 1]);
    db.execute_batch("DROP TRIGGER stop").unwrap();
    confirm(&mut store, 1).unwrap();
    assert_eq!(roles(&reopen(&path)), [0, 2]);
}

#[test]
fn recover_private_keys_after_exit() {
    const DB: &str = "ACTUAL_TRASH_TEST_PRIVATE_DB";
    if let Some(path) = std::env::var_os(DB) {
        let path = Path::new(&path);
        let mut store = reopen(path);
        store.pin_contact("peer", contact()).unwrap();
        prepare(&mut store, 0).unwrap();
        confirm(&mut store, 0).unwrap();
        prepare(&mut store, 1).unwrap();
        let writer = Connection::open(path).unwrap();
        writer
            .execute_batch(
                "PRAGMA cache_size=1; BEGIN IMMEDIATE;
            UPDATE owners SET signing_seed=NULL,pending=NULL;
            DELETE FROM receivers; DELETE FROM contacts;",
            )
            .unwrap();
        std::process::exit(75);
    }
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    drop(create(&path));
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "recover_private_keys_after_exit"])
        .env(DB, &path)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(75));
    let mut store = reopen(&path);
    assert_eq!(roles(&store), [2, 1]);
    let local = store.local().unwrap();
    assert_eq!(local.contacts()["peer"], contact());
    assert_eq!(
        Identity::from(
            local
                .signer(owner())
                .unwrap()
                .software()
                .unwrap()
                .verifying_key()
        ),
        owner()
    );
    assert!(
        store.client().unwrap().snapshot().own[&owner()]
            .authorized
            .contains(&leaf_hash(event(1)))
    );
    confirm(&mut store, 1).unwrap();
    assert_eq!(roles(&store), [3, 2]);
}

#[test]
fn local_record_controls() {
    for mode in 0..20 {
        local::check_records(&[mode, 255, 0]);
    }
}

#[test]
fn recovery_requires_tracking_from_the_first_event() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = ClientStore::create(&path, store::pins()).unwrap();
    store::advance(&mut store, 5, 20);
    let before = store.client().unwrap().snapshot().clone();
    let key = actual_trash_messages::SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap();
    for result in [
        store.import_identity(&KEYS.bytes("mldsa_seed")),
        store.attach_yubikey(&key, 42, 0x9c),
        store.register_own(owner(), None).map(|_| owner()),
        // Absence from the reduced map cannot rule out a signed invalid transition.
        store.import_identity(&[97; 32]),
    ] {
        assert!(matches!(
            result,
            Err(Error::Protocol(client::Error::AlreadyIngested))
        ));
    }
    drop(store);
    let mut store = ClientStore::open(&path, store::pins()).unwrap();
    assert_eq!(store.client().unwrap().snapshot(), &before);
    assert!(matches!(
        store.signer(owner()),
        Err(Error::MissingSigningKey)
    ));
    let id = store.generate_identity().unwrap();
    assert!(store.signer(id).unwrap().software().is_ok());
    assert!(matches!(
        store.register_generated_yubikey(&key, 42, 0x9c),
        Err(Error::SigningKeyConflict)
    ));
    let fresh = actual_trash_messages::SigningKey87::from_seed(&[98; 32]).unwrap();
    let id = store.register_generated_yubikey(&fresh, 42, 0x9c).unwrap();
    assert_eq!(store.attach_yubikey(&fresh, 42, 0x9c).unwrap(), id);
}

#[test]
fn hardware_bindings_are_exclusive_and_preserve_history() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = store::create(&path);
    store.authorize_publish(event(0)).unwrap();
    store::advance(&mut store, 5, 20);
    store.authorize_publish(event(1)).unwrap();
    let snapshot = store.client().unwrap().snapshot().clone();
    let key = actual_trash_messages::SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap();
    for name in ["log_seed", "w0_seed"] {
        let operator = actual_trash_messages::SigningKey87::from_seed(
            &key_events::checkpoints::VECTORS.bytes(name),
        )
        .unwrap();
        assert!(matches!(
            store.attach_yubikey(&operator, u32::MAX, 0x9c),
            Err(Error::OperatorKey)
        ));
    }
    for (serial, slot) in [(0, 0x9c), (42, 0xf9)] {
        assert!(matches!(
            store.attach_yubikey(&key, serial, slot),
            Err(Error::InvalidHardwareKey)
        ));
    }
    for _ in 0..2 {
        assert_eq!(store.attach_yubikey(&key, u32::MAX, 0x9c).unwrap(), owner());
    }
    assert!(matches!(
        store.attach_yubikey(&key, 42, 0x9c),
        Err(Error::SigningKeyConflict)
    ));
    assert!(matches!(
        store.import_identity(&KEYS.bytes("mldsa_seed")),
        Err(Error::SigningKeyConflict)
    ));
    drop(store);
    let store = ClientStore::open(&path, store::pins()).unwrap();
    assert_eq!(store.client().unwrap().snapshot(), &snapshot);
    assert_eq!(
        store.pending_publish(owner()).unwrap().as_deref(),
        Some(event(1))
    );
    let local = store.local().unwrap();
    let StoredSigner::YubiKey { vk, serial, slot } = local.signer(owner()).unwrap() else {
        panic!()
    };
    assert_eq!(vk.as_ref(), key.verifying_key());
    assert_eq!((*serial, *slot), (u32::MAX, 0x9c));
    assert!(matches!(
        local.signer(owner()).unwrap().software(),
        Err(Error::MissingSigningKey)
    ));

    let other = dir.path().join("other");
    let mut software = create(&other);
    assert!(matches!(
        software.attach_yubikey(&key, u32::MAX, 0x9c),
        Err(Error::SigningKeyConflict)
    ));
    // Simulate a trusted restored database. Opaque handles cannot be
    // supplied through the public provisioning API.
    drop(software);
    let db = Connection::open(&other).unwrap();
    for data in [vec![], vec![1u8; 65537]] {
        assert!(
            db.execute(
                "UPDATE owners SET signing_seed=NULL, signing_vk=?, enclave_key=?",
                rusqlite::params![key.verifying_key().as_bytes(), data]
            )
            .is_err()
        );
    }
    db.execute(
        "UPDATE owners SET signing_seed=NULL, signing_vk=?, enclave_key=x'010203'",
        [key.verifying_key().as_bytes()],
    )
    .unwrap();
    drop(db);
    let mut store = reopen(&other);
    assert!(matches!(
        store.attach_yubikey(&key, 42, 0x9c),
        Err(Error::SigningKeyConflict)
    ));
    let local = store.local().unwrap();
    let StoredSigner::SecureEnclave(enclave) = local.signer(owner()).unwrap() else {
        panic!()
    };
    assert_eq!(enclave.verifying_key(), key.verifying_key());
    assert_eq!(enclave.data_representation(), [1, 2, 3]);
}

#[test]
fn signer_cannot_switch_keys_after_owner_checks() {
    use actual_trash_identity::{SignError, Signer, SigningKey87, VerifyingKey87};
    use std::cell::Cell;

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

    let device = Device {
        first: SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap(),
        other: SigningKey87::from_seed(&[99; 32]).unwrap(),
        queried: Cell::new(false),
    };
    let dir = tempdir().unwrap();
    let mut store = create(&dir.path().join("client"));
    let other = store.import_identity(device.other.seed()).unwrap();
    prepare(&mut store, 0).unwrap();
    confirm(&mut store, 0).unwrap();
    let local = store.local().unwrap();
    let view = local.messages(Mode::Interactive, 12, 10);
    let file = b"file".as_slice();
    assert!(view.sign(&device, file).is_err());
    device.queried.set(false);
    let mut output = Vec::new();
    assert!(view.sign_indexed(&device, file, &mut output).is_err());
    assert!(output.is_empty());
    device.queried.set(false);
    assert!(
        view.encrypt(&device, &[owner()], file, &mut output)
            .is_err()
    );
    assert!(!output.is_empty()); // Reached EOF signing after the policy check.
    device.queried.set(false);
    assert!(store.revoke_certificate(&device).is_err());
    device.queried.set(false);
    assert!(
        store
            .prepare_publish(&device, Publication::SigningOnly)
            .is_err()
    );
    for id in [owner(), other] {
        assert!(store.pending_publish(id).unwrap().is_none());
    }
}

#[test]
fn concurrent_change_during_signing_aborts_publication() {
    use actual_trash_identity::{SignError, Signer, SigningKey87, VerifyingKey87};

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
    let mut store = ClientStore::create(&path, config()).unwrap();
    let device = Device(
        &path,
        SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap(),
    );
    // Enrollment also signs and must leave no binding if a concurrent
    // update wins before its commit.
    assert!(matches!(
        store.attach_yubikey(&device, 42, 0x9c),
        Err(Error::Stale)
    ));
    let mut store = reopen(&path);
    assert!(store.client().unwrap().snapshot().own.is_empty());
    store.attach_yubikey(&device.1, 42, 0x9c).unwrap();
    assert!(matches!(
        store.prepare_publish(&device, Publication::Rotate),
        Err(Error::Stale)
    ));
    let store = reopen(&path);
    assert!(store.pending_publish(owner()).unwrap().is_none());
    assert_eq!(store.local().unwrap().receiver_keys().count(), 0);
    assert!(
        store.client().unwrap().snapshot().own[&owner()]
            .authorized
            .is_empty()
    );
}
