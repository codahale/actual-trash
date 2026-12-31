use super::super::{
    Deployment, Entry, Flags, codec,
    storage::fault::{self, Point},
};
use super::*;
use actual_trash_keys::directory::Effect;
use std::{assert_matches, path::Path, sync::LazyLock};

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[3; 32]).unwrap());
static WITNESS: LazyLock<SigningKey87> =
    LazyLock::new(|| SigningKey87::from_seed(&[4; 32]).unwrap());

fn deployment() -> Deployment<'static> {
    Deployment {
        log: (LOG.verifying_key(), "https://log.test"),
        witnesses: vec![WITNESS.verifying_key()],
        threshold: 1,
        faults: 0,
        directories: vec!["https://directory.test"],
    }
}

fn create(path: &Path) -> (ClientStore<'static>, Identity, Box<SigningKey87>) {
    let mut store = ClientStore::create(path, deployment()).unwrap();
    let id = store.generate_identity().unwrap();
    let StoredSigner::Software(key) = store.signer(id).unwrap() else {
        panic!()
    };
    (store, id, key)
}

fn public(raw: &[u8]) -> Box<Key> {
    Box::new(
        Event::parse(raw)
            .unwrap()
            .verify()
            .unwrap()
            .encapsulation_key()
            .unwrap()
            .clone(),
    )
}

fn complete(owner: &mut Owner, id: Identity, raw: &[u8], index: u64) {
    let verified = Event::parse(raw).unwrap().verify().unwrap();
    let entry = owner.audit.entry.get_or_insert_with(|| Entry::empty(id));
    if entry.leaf.apply(index, &verified).unwrap() == Effect::Effective {
        entry.key = verified.encapsulation_key().cloned().map(Box::new);
    }
    owner.audit.size = Some(index + 1);
    owner.reconcile();
}

fn assert_write_failed(point: Point, result: Result<impl std::fmt::Debug>) {
    match point {
        Point::BeforePersist => assert_matches!(result, Err(Error::Io(_))),
        Point::AfterPersist => assert_matches!(result, Err(Error::CommitUnknown(_))),
    }
}

#[test]
fn publication_write_failure_never_releases_event() -> Result<()> {
    for point in [Point::BeforePersist, Point::AfterPersist] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("store");
        let (mut store, id, key) = create(&path);
        let before = codec::encode(&store.profile);
        fault::arm(point, 0);
        assert_write_failed(point, store.prepare_publish(&*key, Publication::Rotate));
        drop(store);

        let store = ClientStore::open(&path, deployment())?;
        if point == Point::BeforePersist {
            assert!(codec::encode(&store.profile) == before);
            continue;
        }
        let [hash] = store.retry_hashes(id)?[..] else {
            panic!("expected a single retry")
        };
        let raw = store.retry(id, hash)?;
        let owner = &store.owners()[&id];
        assert_eq!(leaf_hash(&raw), hash);
        assert_eq!(owner.publications.len(), 1);
        assert_eq!(
            owner.publications[&hash],
            Flags {
                authorized: true,
                ..Flags::default()
            }
        );
        assert!(owner.authorized_encryption);
        assert_eq!(owner.receivers.len(), 1);
        let receiver = &owner.receivers[0];
        assert_eq!(receiver.retired, None);
        assert_eq!(receiver.key, public(&raw));
        assert_eq!(
            Secret::from_seed(&receiver.seed)
                .unwrap()
                .encapsulation_key(),
            receiver.key.as_ref()
        );
    }
    Ok(())
}

#[test]
fn revocation_write_failure_never_reports_success() -> Result<()> {
    for point in [Point::BeforePersist, Point::AfterPersist] {
        for offline in [false, true] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("store");
            let (mut store, id, key) = create(&path);
            let pending = store.prepare_publish(&*key, Publication::Rotate)?;
            let backup = offline
                .then(|| store.revoke_certificate(&*key))
                .transpose()?;
            let mut expected = store.profile.clone();
            fault::arm(point, 0);
            if let Some(cert) = &backup {
                assert_write_failed(point, store.activate_revoke(id, cert.as_bytes()));
            } else {
                assert_write_failed(point, store.revoke(&*key));
            }
            drop(store);

            let store = ClientStore::open(&path, deployment())?;
            if point == Point::AfterPersist {
                let raw = store.revocation(id).unwrap();
                assert_eq!(Revocation::verify(raw)?.identity(), id);
                if let Some(cert) = backup {
                    assert_eq!(raw, cert.as_bytes());
                }
                expected.revocations.insert(id, vec![raw.to_vec()]);
                assert_matches!(store.retry(id, leaf_hash(&pending)), Err(Error::Revoked));
            } else {
                assert_eq!(store.retry(id, leaf_hash(&pending))?, pending);
            }
            assert!(codec::encode(&store.profile) == codec::encode(&expected));
        }
    }
    Ok(())
}

#[test]
fn competing_retries_and_retention() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store");
    let (mut store, id, key) = create(&path);
    assert_eq!(store.retention(id)?, 2);
    store.set_retention(id, 0)?;
    let one = store.prepare_publish(&*key, Publication::Rotate)?;
    let two = store.prepare_publish(&*key, Publication::Rotate)?;
    let signing = store.prepare_publish(&*key, Publication::SigningOnly)?;
    let hash = leaf_hash(&one);
    assert_ne!(public(&one), public(&two));
    drop(store);
    let mut store = ClientStore::open(&path, deployment())?;
    for event in [&one, &two, &signing] {
        let h = leaf_hash(event);
        assert_eq!(&store.retry(id, h)?, event);
        assert_eq!(
            store.owners()[&id].publications[&h],
            Flags {
                authorized: true,
                ..Flags::default()
            }
        );
    }
    assert_eq!(store.prune_retired(id)?, 0);
    assert_eq!(store.owners()[&id].receivers.len(), 2);
    for raw in [&one, &two] {
        let ek = public(raw);
        let stored = store.owners()[&id]
            .receivers
            .iter()
            .find(|r| r.key == ek)
            .unwrap();
        assert_eq!(
            Secret::from_seed(&stored.seed).unwrap().encapsulation_key(),
            ek.as_ref()
        );
    }
    let mut after = store.owners()[&id].clone();
    // No appearance in the next checkpoint cannot disqualify either key.
    after.audit.size = Some(3);
    after.audit.entry = Some(Entry::empty(id));
    after.reconcile();
    assert_eq!(after.receivers.len(), 2);
    assert_eq!(after.retries.len(), 3);
    for (winner, loser) in [(&one, &two), (&two, &one)] {
        let mut owner = after.clone();
        complete(&mut owner, id, winner, 3);
        complete(&mut owner, id, loser, 4);
        assert_eq!(owner.receivers.len(), 1);
        assert_eq!(owner.receivers[0].key, public(winner));
        assert!(owner.retries.is_empty());
        assert_eq!(owner.publications.len(), 3);
    }
    store.discard_receiver(id, &public(&one))?;
    let store = ClientStore::open(&path, deployment())?;
    assert_matches!(store.retry(id, hash), Err(Error::NoPendingPublication));
    assert_eq!(store.retry(id, leaf_hash(&two))?, two);
    let mut owner = store.owners()[&id].clone();
    complete(&mut owner, id, &one, 2);
    assert!(owner.publications[&hash].authorized);
    assert!(owner.receivers.is_empty());
    assert_eq!(owner.audit.entry.unwrap().key.unwrap(), public(&one));
    Ok(())
}

#[test]
fn trusted_backup_and_recovery_preserve_alerts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut source, id, key) = create(&dir.path().join("source"));
    let raw = source.prepare_publish(&*key, Publication::Rotate)?;
    let hash = leaf_hash(&raw);
    let first = source.export_authorizations(id)?;
    let second = leaf_hash(&source.prepare_publish(&*key, Publication::SigningOnly)?);
    let full = source.export_authorizations(id)?;
    let path = dir.path().join("restore");
    let mut store = ClientStore::create(&path, deployment())?;
    assert_eq!(store.import_identity(key.seed())?, id);
    assert!(store.owners()[&id].recovery);
    assert_matches!(
        store.prepare_publish(&*key, Publication::Rotate),
        Err(Error::Restricted)
    );
    assert_matches!(
        store.import_authorizations(Identity::from([9; 64]), &first),
        Err(Error::InvalidBackup)
    );
    let mut corrupt = first.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert_matches!(
        store.import_authorizations(id, &corrupt),
        Err(Error::InvalidBackup)
    );
    assert_eq!(store.import_authorizations(id, &first)?, 1);
    assert_eq!(store.import_authorizations(id, &first)?, 0);
    assert!(matches!(
        store.signing_owner(id, false),
        Err(Error::Restricted)
    ));
    assert_eq!(store.export_authorizations(id)?, first);
    assert_matches!(store.retry(id, hash), Err(Error::Restricted));
    let mut store = ClientStore::open(&path, deployment())?;
    assert!(store.owners()[&id].recovery);
    assert!(store.owners()[&id].receivers.is_empty());
    assert!(store.retry_hashes(id)?.is_empty());
    store.profile.pin.highest = Some(5);
    let owner = store.profile.owner_mut(id)?;
    owner.publications.entry(second).or_default().included = true;
    owner.unresolved.extend([(0, second), (3, second)]);
    owner.pending = 5;
    owner.recovery = false;
    store.begin_recovery(id)?;
    assert_eq!(store.import_authorizations(id, &full)?, 1);
    let store = ClientStore::open(&path, deployment())?;
    let owner = &store.owners()[&id];
    assert!(owner.recovery);
    assert_eq!(owner.pending, 5);
    assert_eq!(owner.audit.size, None);
    assert_eq!(owner.unresolved.len(), 2);
    assert!(owner.publications[&second].included);
    assert_eq!(store.export_authorizations(id)?, full);
    Ok(())
}

#[test]
fn direct_and_offline_revocation_survive_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store");
    let (mut store, id, key) = create(&path);
    let body = store.prepare_publish(&*key, Publication::Rotate)?;
    let backup = store.revoke_certificate(&*key)?;
    assert!(store.revocation(id).is_none());
    let other = store.generate_identity()?;
    assert_matches!(
        store.activate_revoke(other, backup.as_bytes()),
        Err(Error::KeyMismatch)
    );
    let mut invalid = backup.as_bytes().to_vec();
    *invalid.last_mut().unwrap() ^= 1;
    assert_matches!(store.import_revoke(&invalid), Err(Error::InvalidEvent));
    store.begin_recovery(id)?;
    store.activate_revoke(id, backup.as_bytes())?;
    let mut store = ClientStore::open(&path, deployment())?;
    assert_eq!(store.revocation(id), Some(backup.as_bytes()));
    assert_eq!(store.owners()[&id].receivers.len(), 1);
    assert_matches!(store.retry(id, leaf_hash(&body)), Err(Error::Revoked));
    assert_matches!(
        store.prepare_publish(&*key, Publication::Rotate),
        Err(Error::Revoked)
    );
    let live = store.revoke(&*key)?;
    assert_eq!(live, backup.as_bytes());
    let path = dir.path().join("remote");
    let mut remote = ClientStore::create(&path, deployment())?;
    assert_eq!(remote.import_revoke(&live)?, id);
    assert!(remote.owners().is_empty());
    assert!(remote.contact(id).is_none());
    remote.pin_contact("example", id)?;
    assert_eq!(
        ClientStore::open(&path, deployment())?.revocation(id),
        Some(backup.as_bytes())
    );
    Ok(())
}

#[test]
fn imports_and_token_enrollment_preserve_owner_restrictions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store");
    let mut store = ClientStore::create(&path, deployment())?;
    assert_matches!(store.import_identity(LOG.seed()), Err(Error::OperatorKey));
    assert_matches!(
        store.register_own(Identity::from(WITNESS.verifying_key())),
        Err(Error::OperatorKey)
    );
    let key = SigningKey87::from_seed(&[6; 32]).unwrap();
    assert_matches!(
        store.attach_yubikey(&key, 0, 0x9c),
        Err(Error::InvalidHardwareKey)
    );
    assert_matches!(
        store.attach_yubikey(&key, 3, 0),
        Err(Error::InvalidHardwareKey)
    );
    let id = store.attach_yubikey(&key, 3, 0x9c)?;
    assert!(store.owners()[&id].recovery);
    assert_matches!(
        store.register_generated_yubikey(&key, 3, 0x9c),
        Err(Error::SigningKeyConflict)
    );
    assert_matches!(
        store.import_identity(key.seed()),
        Err(Error::SigningKeyConflict)
    );
    assert_matches!(
        store.attach_yubikey(&key, 4, 0x9c),
        Err(Error::SigningKeyConflict)
    );
    let key = SigningKey87::from_seed(&[7; 32]).unwrap();
    let generated = store.register_generated_yubikey(&key, 4, 0x9c)?;
    assert!(!store.owners()[&generated].restricted());
    let raw = store.prepare_publish(&key, Publication::Rotate)?;
    let backup = store.export_authorizations(generated)?;
    assert_eq!(store.attach_yubikey(&key, 4, 0x9c)?, generated);
    let store = ClientStore::open(&path, deployment())?;
    assert_eq!(store.export_authorizations(generated)?, backup);
    assert_eq!(store.retry(generated, leaf_hash(&raw))?, raw);
    assert!(matches!(
        store.signer(id)?.software(),
        Err(Error::MissingSigningKey)
    ));
    assert!(matches!(
        store.signer(id)?,
        StoredSigner::YubiKey {
            serial: 3,
            slot: 0x9c,
            ..
        }
    ));
    Ok(())
}

#[test]
fn trusted_enclave_bindings_are_bounded_and_exclusive() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store");
    let (mut store, id, key) = create(&path);
    assert_matches!(
        store.attach_yubikey(&*key, 42, 0x9c),
        Err(Error::SigningKeyConflict)
    );
    // Simulate a trusted restore. No public API accepts opaque handles.
    for size in [0, 65_537, 3] {
        store.update(|profile| {
            profile.owner_mut(id)?.signer = Some(SavedSigner::Enclave(
                Box::new(key.verifying_key().clone()),
                Zeroizing::new(vec![42; size]),
            ));
            Ok(())
        })?;
        if size != 3 {
            assert!(matches!(
                ClientStore::open(&path, deployment()),
                Err(Error::Corrupt)
            ));
        }
    }
    let mut store = ClientStore::open(&path, deployment())?;
    assert_matches!(
        store.attach_yubikey(&*key, 42, 0x9c),
        Err(Error::SigningKeyConflict)
    );
    let StoredSigner::SecureEnclave(enclave) = store.signer(id)? else {
        panic!("missing restored key");
    };
    assert_eq!(enclave.verifying_key(), key.verifying_key());
    assert_eq!(enclave.data_representation(), [42; 3]);
    Ok(())
}

#[test]
fn device_cannot_switch_keys_after_owner_checks() -> Result<()> {
    use super::super::offline::{Fixture, signer};
    use crate::{Messages, Mode};
    use std::cell::Cell;
    struct Device<'a> {
        first: &'a SigningKey87,
        other: &'a SigningKey87,
        queried: Cell<bool>,
    }
    impl Signer for Device<'_> {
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
        ) -> std::result::Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>, SignError> {
            self.other.try_sign(message, context)
        }
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store");
    let mut store = ClientStore::create(&path, deployment())?;
    let key = signer();
    let other = SigningKey87::from_seed(&[8; 32]).unwrap();
    let device = || Device {
        first: key,
        other: &other,
        queried: Cell::new(false),
    };
    assert_matches!(
        store.attach_yubikey(&device(), 42, 0x9c),
        Err(Error::Signing(_))
    );
    assert!(store.owners().is_empty());
    let first = store.register_generated_yubikey(key, 42, 0x9c)?;
    let second = store.register_generated_yubikey(&other, 43, 0x9c)?;
    assert!(store.revoke_certificate(&device()).is_err());
    assert!(
        store
            .prepare_publish(&device(), Publication::Rotate)
            .is_err()
    );
    let store = ClientStore::open(&path, deployment())?;
    for id in [first, second] {
        assert!(store.retry_hashes(id)?.is_empty());
        assert!(store.owners()[&id].receivers.is_empty());
    }
    let audited = Fixture::new(first, Some(1));
    let view = Messages::new(&audited, Mode::Interactive, || Some(12), 10);
    let file = b"file".as_slice();
    assert!(view.sign(&device(), file).is_err());
    let mut output = Vec::new();
    assert!(view.sign_indexed(&device(), file, &mut output).is_err());
    assert!(output.is_empty());
    assert!(
        view.encrypt(&device(), &[first], file, &mut output)
            .is_err()
    );
    assert!(!output.is_empty()); // Reached EOF signing after the policy check.
    Ok(())
}

struct Concurrent<'a> {
    key: &'a SigningKey87,
    path: &'a Path,
    certificate: &'a [u8],
}

impl Signer for Concurrent<'_> {
    fn verifying_key(&self) -> &VerifyingKey87 {
        self.key.verifying_key()
    }
    fn try_sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> std::result::Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>, SignError> {
        let signature = self.key.try_sign(message, context)?;
        let mut store = ClientStore::open(self.path, deployment()).unwrap();
        store.import_revoke(self.certificate).unwrap();
        Ok(signature)
    }
}

#[test]
fn concurrent_revocation_during_signing_prevents_release() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store");
    let (mut store, id, key) = create(&path);
    let cert = store.revoke_certificate(&*key)?;
    let race = Concurrent {
        key: &key,
        path: &path,
        certificate: cert.as_bytes(),
    };
    assert_matches!(
        store.prepare_publish(&race, Publication::Rotate),
        Err(Error::Stale)
    );
    assert_matches!(store.retry(id, [0; 64]), Err(Error::Stale));
    assert_matches!(store.revoke(&*key), Err(Error::Stale));
    let store = ClientStore::open(&path, deployment())?;
    assert_eq!(store.revocation(id), Some(cert.as_bytes()));
    assert!(store.owners()[&id].receivers.is_empty());
    assert!(store.owners()[&id].publications.is_empty());
    Ok(())
}

#[test]
fn enrollment_never_replaces_a_concurrent_update() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store");
    let (mut store, id, key) = create(&path);
    let cert = store.revoke_certificate(&*key)?;
    let token = SigningKey87::from_seed(&[8; 32]).unwrap();
    let race = Concurrent {
        key: &token,
        path: &path,
        certificate: cert.as_bytes(),
    };
    assert_matches!(store.attach_yubikey(&race, 42, 0x9c), Err(Error::Stale));
    let store = ClientStore::open(&path, deployment())?;
    assert_eq!(store.revocation(id), Some(cert.as_bytes()));
    assert_eq!(store.owners().len(), 1);
    assert!(store.signer(id)?.software().is_ok());
    Ok(())
}

#[test]
fn audited_hash_drives_retirement_even_after_receiver_loss() -> Result<()> {
    use actual_trash_keys::{
        certificate::{Body, CosignResponse},
        directory::Directory,
        tlog::Frontier,
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store");
    let (mut store, id, key) = create(&path);
    let first = store.prepare_publish(&*key, Publication::Rotate)?;
    let hash = leaf_hash(&first);
    let mut frontier = Frontier::default();
    frontier.append(hash)?;
    let mut dir = Directory::default();
    dir.append(&Event::parse(&first)?.verify()?)?;
    let body = Body::from_replay(Identity::from(LOG.verifying_key()), &frontier, &dir)?;
    let sig = LOG.sign(&body.encode(), Body::LOG_CONTEXT).unwrap();
    let mut vote = 1u64.to_be_bytes().to_vec();
    vote.extend(
        WITNESS
            .sign(&body.timestamped(1), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    let pair = (
        Identity::from(WITNESS.verifying_key()),
        CosignResponse::parse(&vote)?,
    );
    let cert = deployment().pins()?.assemble(&body, &sig, &[pair].into())?;
    store.update(|p| {
        p.pin.highest = Some(1);
        p.pin.frontier = Some(frontier);
        p.pin.certificate = Some(cert.into());
        let owner = p.owners.get_mut(&id).unwrap();
        complete(owner, id, &first, 0);
        owner.checkpoint = p.pin.certificate.clone();
        owner.audit.freshness.status = Some(super::super::Status::StaleCheckpoint);
        let flags = owner.publications.get_mut(&hash).unwrap();
        flags.included = true;
        flags.effective = true;
        Ok(())
    })?;
    let mut store = ClientStore::open(&path, deployment())?;
    store.discard_receiver(id, &public(&first))?;
    let mut store = ClientStore::open(&path, deployment())?;
    assert_matches!(store.retry(id, hash), Err(Error::NoPendingPublication));
    // The completed audit establishes the signing policy despite key loss.
    store.signing_owner(id, false)?;
    let retirement = store.prepare_publish(&*key, Publication::SigningOnly)?;
    let replacement = store.prepare_publish(&*key, Publication::Rotate)?;
    for raw in [&retirement, &replacement] {
        assert_eq!(Event::parse(raw)?.publication(), Some((1, &hash)));
        assert_eq!(store.retry(id, leaf_hash(raw))?, *raw);
    }
    assert_eq!(store.owners()[&id].receivers.len(), 1);
    let mut owner = store.owners()[&id].clone();
    complete(&mut owner, id, &retirement, 1);
    assert_eq!(owner.receivers[0].retired, Some(2));
    assert_eq!(owner.prune(0), 1);
    Ok(())
}

#[test]
fn retry_rechecks_predecessor_authorization_receiver_and_restrictions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut store, id, key) = create(&dir.path().join("store"));
    let raw = store.prepare_publish(&*key, Publication::Rotate)?;
    let hash = leaf_hash(&raw);
    let original = store.owners()[&id].clone();
    let mut bad = original.clone();
    bad.receivers.clear();
    store.profile.owners.insert(id, bad);
    assert_matches!(store.retry(id, hash), Err(Error::MissingReceiver));
    let mut bad = original.clone();
    bad.publications.clear();
    store.profile.owners.insert(id, bad);
    assert_matches!(store.retry(id, hash), Err(Error::Corrupt));
    let mut bad = original.clone();
    complete(&mut bad, id, &raw, 0);
    bad.retries.insert(hash, raw);
    store.profile.owners.insert(id, bad);
    assert_matches!(store.retry(id, hash), Err(Error::InvalidEvent));
    for condition in 0..3 {
        let mut blocked = original.clone();
        match condition {
            0 => blocked.pending = 1,
            1 => blocked.recovery = true,
            _ => {
                blocked.unresolved.insert((4, [3; 64]));
            }
        }
        store.profile.owners.insert(id, blocked);
        assert_matches!(store.retry(id, hash), Err(Error::Restricted));
        assert_matches!(
            store.prepare_publish(&*key, Publication::Rotate),
            Err(Error::Restricted)
        );
        store.revoke_certificate(&*key)?;
    }
    Ok(())
}
