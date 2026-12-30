use super::*;
use crate::store::ClientStore;
use actual_trash_keys::{
    EncapsulationKey1024, State,
    checkpoint::{CheckpointBody, CheckpointBuilder},
    client::{Freshness, Reason},
    tlog::Frontier,
};
use std::{assert_matches, fs, process::Command, sync::LazyLock, time::Instant};
use verified_garbage::mldsa87::SigningKey87;

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[13; 32]).unwrap());

fn pins() -> Deployment<'static> {
    Deployment {
        log: (LOG.verifying_key(), "https://log.test"),
        witnesses: vec![],
        threshold: 0,
        faults: 0,
    }
}

// The protocol tests exercise replay. Here we synthesize a signed frontier to
// exercise storage with an arbitrary number of encryption-enabled identities.
fn update(size: u64) -> Update {
    let frontier = Frontier::restore(size, &vec![[3; 64]; size.count_ones() as usize]).unwrap();
    let body = CheckpointBody::from_frontier(LOG.verifying_key(), &frontier);
    let r = body.signing_request(LOG.verifying_key()).unwrap();
    let sig = LOG.sign(r.message(), r.context()).unwrap();
    let cp = CheckpointBuilder::new(r.finish(&sig).unwrap());
    let ek = EncapsulationKey1024::from_bytes(&[0; 1568]).unwrap();
    let mut identities = std::collections::BTreeMap::new();
    for i in 0..size {
        let mut id = [0; 64];
        id[..8].copy_from_slice(&i.to_be_bytes());
        identities.insert(
            Identity::from_bytes(id),
            State::Active {
                seq: 0,
                ek: Some(Box::new(ek.clone())),
                leaf_hash: id,
            },
        );
    }
    Update {
        checkpoint: cp.as_bytes().to_vec(),
        frontier,
        partial_tile: Some(vec![]),
        identities,
        own: Default::default(),
        freshness: Freshness::NotFresh(Reason::NoWitnesses),
        last_verified_sync_time: None,
    }
}

fn advance(store: &mut ClientStore<'_>, update: &Update) -> Result<()> {
    store.storage.apply(store.client.snapshot(), update)
}

fn fail<const N: u8>(file: &File, step: u8) -> io::Result<()> {
    if step == N {
        Err(io::Error::other("injected sync failure"))
    } else {
        file.sync_all()
    }
}

#[test]
fn a_missing_or_short_view_blocks_profile_updates() {
    for name in VIEWS {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let mut store = ClientStore::create(&path, pins()).unwrap();
        let original = fs::read(path.join(PROFILES[0])).unwrap();
        let file = path.join(name);
        if name == VIEWS[0] {
            fs::write(&file, []).unwrap();
            assert_matches!(store.generate_identity(), Err(Error::Corrupt));
        }
        fs::remove_file(file).unwrap();
        assert_matches!(store.generate_identity(), Err(Error::Io(_)));
        assert!(ClientStore::open(&path, pins()).is_err());
        assert_eq!(fs::read(path.join(PROFILES[0])).unwrap(), original);
        assert_eq!(fs::metadata(path.join(PROFILES[1])).unwrap().len(), 0);
    }
}

#[cfg(unix)]
#[test]
fn a_link_cannot_redirect_an_inactive_view_write() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let mut store = ClientStore::create(&path, pins()).unwrap();
    let active = path.join(VIEWS[0]);
    let inactive = path.join(VIEWS[1]);
    let original = fs::read(&active).unwrap();
    fs::remove_file(&inactive).unwrap();
    std::os::unix::fs::symlink(&active, &inactive).unwrap();
    let delta = update(1);
    assert_matches!(advance(&mut store, &delta), Err(Error::Corrupt));
    fs::remove_file(&inactive).unwrap();
    fs::hard_link(&active, &inactive).unwrap();
    assert_matches!(advance(&mut store, &delta), Err(Error::Corrupt));
    assert_eq!(fs::read(&active).unwrap(), original);
}

#[test]
fn uncertain_commits_disable_the_writer() {
    let delta = update(2);
    for step in 1..=3 {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let mut store = ClientStore::create(&path, pins()).unwrap();
        store.storage.sync = match step {
            1 => fail::<1>,
            2 => fail::<2>,
            _ => fail::<3>,
        };
        let result = advance(&mut store, &delta);
        if step == 1 {
            assert_matches!(result, Err(Error::Io(_)));
        } else {
            assert_matches!(result, Err(Error::CommitUnknown(_)));
        }
        assert!(matches!(store.client(), Err(Error::Stale)));
        assert_matches!(
            store.review(Identity::from(LOG.verifying_key()), 3),
            Err(Error::Stale)
        );
        drop(store);
        let recovered = ClientStore::open(&path, pins()).unwrap();
        assert_eq!(
            recovered.client().unwrap().snapshot().frontier.size(),
            if step == 1 { 0 } else { 2 }
        );
    }
}

#[test]
fn exit_before_and_after_each_barrier() {
    const PATH: &str = "ACTUAL_TRASH_CRASH_CLIENT";
    const STEP: &str = "ACTUAL_TRASH_CRASH_STEP";
    if let Some(path) = std::env::var_os(PATH) {
        let mut store = ClientStore::open(path, pins()).unwrap();
        store.storage.sync = |file, step| {
            let cut = std::env::var(STEP).unwrap().parse::<u8>().unwrap();
            if cut == step * 2 - 1 {
                std::process::exit(79);
            }
            file.sync_all()?;
            if cut == step * 2 {
                std::process::exit(79);
            }
            Ok(())
        };
        advance(&mut store, &update(2)).unwrap();
        panic!("missing crash");
    }
    for cut in 1..=6 {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client");
        let mut store = ClientStore::create(&path, pins()).unwrap();
        let id = store.generate_identity().unwrap();
        drop(store);
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "store::storage::tests::exit_before_and_after_each_barrier",
            ])
            .env(PATH, &path)
            .env(STEP, cut.to_string())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(79));
        let mut store = ClientStore::open(&path, pins()).unwrap();
        let expected = if cut <= 2 { 0 } else { 2 };
        let snapshot = store.client().unwrap().snapshot();
        assert_eq!(snapshot.frontier.size(), expected);
        assert_eq!(snapshot.identities.len(), expected as usize);
        store.signer(id).unwrap();
        assert!(!Locked::acquire(&path, false).unwrap().dirty().unwrap());
        store.pin_contact("test", id).unwrap();
        assert_eq!(
            ClientStore::open(&path, pins())
                .unwrap()
                .local()
                .unwrap()
                .contacts()["test"],
            id
        );
    }
}

#[test]
fn selected_view_and_profile_must_validate_before_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let mut store = ClientStore::create(&path, pins()).unwrap();
    let first = path.join(PROFILES[0]);
    let second = path.join(PROFILES[1]);
    let genesis = fs::read(&first).unwrap();
    advance(&mut store, &update(1)).unwrap();
    drop(store);
    let complete = fs::read(&second).unwrap();
    fs::write(&first, &genesis).unwrap();
    let view = path.join(VIEWS[1]);
    let data = fs::read(&view).unwrap();
    for cut in [0, 4, data.len() / 2, data.len() - 1] {
        fs::write(&view, &data[..cut]).unwrap();
        assert!(ClientStore::open(&path, pins()).is_err());
        assert_eq!(fs::read(&first).unwrap(), genesis);
        assert_eq!(fs::read(&second).unwrap(), complete);
    }
    let mut damaged = data.clone();
    damaged[40] ^= 1;
    fs::write(&view, damaged).unwrap();
    assert!(ClientStore::open(&path, pins()).is_err());
    fs::write(&view, data).unwrap();
    for field in [4, 5, 6, 29, HEADER, HEADER + 80] {
        let mut bad = complete.clone();
        bad[field] ^= 2;
        let (body, hash) = bad.split_last_chunk_mut::<DIGEST>().unwrap();
        *hash = Sha512::digest(body);
        fs::write(&second, &bad).unwrap();
        assert!(ClientStore::open(&path, pins()).is_err());
        assert_eq!(fs::read(&first).unwrap(), genesis);
        assert_eq!(fs::read(&second).unwrap(), bad);
    }
    for cut in [
        1,
        HEADER - 1,
        HEADER,
        complete.len() / 2,
        complete.len() - 1,
        complete.len(),
    ] {
        let mut partial = complete[..cut].to_vec();
        if cut == complete.len() {
            partial[HEADER] ^= 1;
        }
        fs::write(&second, &partial).unwrap();
        let restored = ClientStore::open(&path, pins()).unwrap();
        assert_eq!(restored.client().unwrap().snapshot().frontier.size(), 0);
        assert_eq!(fs::metadata(&second).unwrap().len(), 0);
    }
    fs::write(&second, &complete).unwrap();
    assert_eq!(
        ClientStore::open(&path, pins())
            .unwrap()
            .client()
            .unwrap()
            .snapshot()
            .frontier
            .size(),
        1
    );
    assert_eq!(fs::metadata(&first).unwrap().len(), 0);
}

#[test]
fn lock_survives_truncation_and_excludes_other_processes() {
    const PATH: &str = "ACTUAL_TRASH_CLIENT_LOCK";
    if let Some(path) = std::env::var_os(PATH) {
        let file = open_file(Path::new(&path), true).unwrap();
        assert_matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock));
        assert_matches!(file.try_lock_shared(), Err(fs::TryLockError::WouldBlock));
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profile.0");
    let mut file = create_file(&path).unwrap();
    file.lock().unwrap();
    file.write_all(b"test").unwrap();
    file.set_len(0).unwrap();
    file.sync_all().unwrap();
    let other = open_file(&path, true).unwrap();
    assert_matches!(other.try_lock(), Err(fs::TryLockError::WouldBlock));
    assert!(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "store::storage::tests::lock_survives_truncation_and_excludes_other_processes"
            ])
            .env(PATH, &path)
            .status()
            .unwrap()
            .success()
    );
    file.unlock().unwrap();
    other.try_lock().unwrap();
}

#[test]
#[ignore = "set CLIENT_IDENTITIES and run in release mode to measure snapshot I/O"]
fn snapshot_scale() {
    let size = std::env::var("CLIENT_IDENTITIES").unwrap().parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let mut store = ClientStore::create(&path, pins()).unwrap();
    let delta = update(size);
    let start = Instant::now();
    advance(&mut store, &delta).unwrap();
    let commit = start.elapsed();
    drop(delta);
    drop(store);
    let start = Instant::now();
    let mut store = ClientStore::open(&path, pins()).unwrap();
    let open = start.elapsed();
    assert_eq!(
        store.client().unwrap().snapshot().identities.len(),
        size as usize
    );
    let start = Instant::now();
    store
        .pin_contact("test", Identity::from(LOG.verifying_key()))
        .unwrap();
    let edit = start.elapsed();
    eprintln!(
        "{size} identities, {} bytes, commit {commit:?}, open {open:?}, profile edit {edit:?}",
        store.storage.view.length
    );
}
