#![forbid(unsafe_code)]

#[cfg(feature = "sync")]
#[path = "../../test-support/client_dir.rs"]
pub mod client_dir;
#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[cfg(feature = "sync")]
pub use key_events::vector;
#[path = "support/store.rs"]
pub mod store;

use actual_trash_client::{
    Sender,
    thin::{ClientStore, Error},
};
use actual_trash_keys::Identity;
use std::{assert_matches, fs, process::Command, sync::Barrier};
use store::{BACKUPS, CHECKPOINTS, Fixture, contact, create, event, frontier, owner, pins, reopen};
use tempfile::tempdir;

#[test]
fn initialization_schema_and_deployment_binding() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    assert!(matches!(
        ClientStore::open(&path, pins()),
        Err(Error::Uninitialized)
    ));
    let mut store = create(&path);
    store.pin_contact("alice", contact()).unwrap();
    assert!(matches!(
        ClientStore::create(&path, pins()),
        Err(Error::AlreadyExists)
    ));
    let mut reversed = pins();
    reversed.witnesses.reverse();
    assert_eq!(
        ClientStore::open(&path, reversed).unwrap().contacts()["alice"],
        contact()
    );
    for case in 0..6 {
        let mut other = pins();
        match case {
            0 => other.log.1 = "http://elsewhere.test",
            1 => other.directories.push("http://elsewhere.test"),
            2 => other.faults = 0,
            3 => other.threshold = 0,
            4 => {
                other.witnesses.swap_remove(0);
            }
            _ => other.log.0 = other.witnesses[1],
        };
        assert!(matches!(
            ClientStore::open(&path, other),
            Err(Error::Configuration)
        ));
    }
    let mut data = Fixture::read(&path);
    data.header[4] = 0;
    data.save(&path);
    assert!(matches!(
        ClientStore::open(&path, pins()),
        Err(Error::Corrupt)
    ));
}

#[test]
fn permissions_links_and_truncated_state_do_not_become_first_use() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    drop(create(&path));
    let file = path.join("profile");
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        for path in [&path, &file, &path.join("lock")] {
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            ClientStore::open(&path, pins()),
            Err(Error::Corrupt)
        ));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = path.join("copy");
        fs::hard_link(&file, &alias).unwrap();
        assert!(matches!(
            ClientStore::open(&path, pins()),
            Err(Error::Corrupt)
        ));
        fs::remove_file(&file).unwrap();
        symlink(&alias, &file).unwrap();
        assert!(matches!(
            ClientStore::open(&path, pins()),
            Err(Error::Corrupt)
        ));
        fs::remove_file(&file).unwrap();
        fs::rename(alias, &file).unwrap();
    }
    let mut bytes = fs::read(&file).unwrap();
    for end in [0, 4, 5, 70, 90, bytes.len() - 1] {
        fs::write(&file, &bytes[..end]).unwrap();
        assert!(matches!(
            ClientStore::open(&path, pins()),
            Err(Error::Corrupt)
        ));
    }
    bytes[93] ^= 1;
    fs::write(&file, &bytes).unwrap();
    assert!(matches!(
        ClientStore::open(&path, pins()),
        Err(Error::Corrupt)
    ));
    fs::remove_file(&file).unwrap();
    assert!(ClientStore::open(&path, pins()).is_err());
    assert!(matches!(
        ClientStore::create(&path, pins()),
        Err(Error::AlreadyExists)
    ));
}

#[test]
fn malformed_records_and_valid_controls() {
    for mode in 0..16 {
        store::check_records(&[mode, 0xaa, 0x55]);
    }
}

#[test]
fn frontier_repair_is_separate_from_loss_of_the_certificate() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    store
        .restore_pin(&CHECKPOINTS[2], Some(frontier(3)))
        .unwrap();
    store
        .import_authorizations(owner(), &BACKUPS.bytes_vec("both"))
        .unwrap();
    store.import_revoke(event(3)).unwrap();
    let profile = path.join("profile");
    let mut data = fs::read(&profile).unwrap();
    data.pop();
    fs::write(&profile, &data).unwrap();
    let mut store = reopen(&path);
    assert_eq!(store.checkpoint().unwrap(), &CHECKPOINTS[2]);
    assert_matches!(store.authorize_pin_reset(), Err(Error::Configuration));
    store.pin_contact("alias", owner()).unwrap();
    let saved = Fixture::read(&path);
    assert!(saved.roots.is_empty());
    let mut bytes = saved.encode();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&profile, bytes).unwrap();
    let mut store = reopen(&path);
    assert!(store.checkpoint().is_none());
    assert_eq!(store.resolve_sender(owner()), Sender::Revoked);
    assert_matches!(
        store.restore_pin(&CHECKPOINTS[1], None),
        Err(Error::InvalidBackup)
    );
    store.authorize_pin_reset().unwrap();
    let mut store = reopen(&path);
    assert_matches!(
        store.restore_pin(&CHECKPOINTS[1], None),
        Err(Error::InvalidBackup)
    );
    store
        .restore_pin(&CHECKPOINTS[2], Some(frontier(3)))
        .unwrap();
    let store = reopen(&path);
    assert_eq!(store.contacts()["alias"], owner());
    assert_eq!(store.revocation(owner()).unwrap(), event(3));
    assert_eq!(
        store.export_authorizations(owner()).unwrap(),
        BACKUPS.bytes_vec("both")
    );
    assert_eq!(
        Fixture::read(&path).roots,
        frontier(3).roots().as_flattened()
    );
    assert!(store.owners()[&owner()].audit.size.is_none());
}

#[test]
fn failed_writes_leave_the_previous_generation_usable() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    let original = fs::read(path.join("profile")).unwrap();
    let lock = path.join("lock");
    let old = path.join("unavailable");
    fs::rename(&lock, &old).unwrap();
    assert_matches!(store.import_revoke(event(3)), Err(Error::Io(_)));
    assert_matches!(store.pin_contact("lost", contact()), Err(Error::Io(_)));
    assert_matches!(store.restore_pin(&CHECKPOINTS[0], None), Err(Error::Io(_)));
    fs::rename(&old, &lock).unwrap();
    assert_eq!(fs::read(path.join("profile")).unwrap(), original);
    assert!(store.revocation(owner()).is_none());
    assert!(store.contacts().is_empty() && store.checkpoint().is_none());
    store.import_revoke(event(3)).unwrap();
    assert_eq!(reopen(&path).revocation(owner()), Some(event(3)));
}

#[test]
fn one_competing_writer_commits_even_when_updating_distinct_aliases() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let barrier = Barrier::new(2);
    let first = create(&path);
    let second = reopen(&path);
    let winners = std::thread::scope(|scope| {
        let writers = [(first, "first"), (second, "second")].map(|(mut store, name)| {
            let gate = &barrier;
            scope.spawn(move || {
                gate.wait();
                match store.pin_contact(name, contact()) {
                    Ok(()) => Some(name),
                    Err(Error::Stale) => None,
                    result => panic!("unexpected write result {result:?}"),
                }
            })
        });
        writers
            .into_iter()
            .filter_map(|job| job.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(winners.len(), 1);
    let store = reopen(&path);
    assert_eq!(store.contacts().len(), 1);
    assert_eq!(store.contacts()[winners[0]], contact());
}

#[test]
fn recover_after_process_exit() {
    const CHILD: &str = "ACTUAL_TRASH_RECOVERY_TEST_CHILD";
    if let Some(path) = std::env::var_os(CHILD) {
        let mut store = create(path.as_ref());
        store
            .restore_pin(&CHECKPOINTS[1], Some(frontier(2)))
            .unwrap();
        store
            .import_authorizations(owner(), &BACKUPS.bytes_vec("both"))
            .unwrap();
        store.pin_contact("pinned", contact()).unwrap();
        store.import_revoke(event(3)).unwrap();
        std::process::exit(73);
    }
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "recover_after_process_exit"])
        .env(CHILD, &path)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(73));
    let store = reopen(&path);
    assert_eq!(store.contacts()["pinned"], contact());
    assert_eq!(store.revocation(owner()), Some(event(3)));
    assert_eq!(store.checkpoint().unwrap(), &CHECKPOINTS[1]);
    assert_eq!(
        store.export_authorizations(owner()).unwrap(),
        BACKUPS.bytes_vec("both")
    );
    assert!(store.owners()[&owner()].recovery);
}

#[test]
fn unrelated_revocations_survive_contact_removal_and_readdition() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = ClientStore::create(&path, pins()).unwrap();
    store.import_revoke(event(3)).unwrap();
    assert!(store.contact(owner()).is_none() && store.owners().is_empty());
    for name in ["first", "second"] {
        store.pin_contact(name, owner()).unwrap();
        assert_eq!(store.resolve_sender(owner()), Sender::Revoked);
        store.remove_contact(name, owner()).unwrap();
        store = reopen(&path);
        assert_eq!(store.resolve_sender(owner()), Sender::Revoked);
        assert_eq!(
            store.resolve_sender(Identity::from_bytes([0; 64])),
            Sender::Unchecked
        );
    }
}

#[cfg(feature = "sync")]
#[tokio::test]
async fn replay_recovers_the_history_but_only_original_hashes_resolve_alerts() {
    use actual_trash_client::thin::{Network, Selection, Status};
    use actual_trash_keys::leaf_hash;
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let directory = client_dir::Directory::new().await;
    directory.set_size(2);
    let config = store::deployment(&directory.url);
    let network = Network::new(&config, &[]).unwrap();
    let mut store = ClientStore::create(&path, config.clone()).unwrap();
    let id = owner();
    store.register_own(id).unwrap();
    store
        .import_authorizations(id, &BACKUPS.bytes_vec("initial"))
        .unwrap();
    store.pin_contact("self", id).unwrap();
    let contact = store
        .refresh(&network, 0, Selection::Contacts, || Some(101), |_| {})
        .await
        .unwrap();
    assert_eq!(contact.contacts[&id], Status::Verified);
    assert!(contact.audits.is_empty());
    let store_view = ClientStore::open(&path, config.clone()).unwrap();
    assert_eq!(store_view.owners()[&id].pending, 2);
    assert_eq!(store_view.owners()[&id].audit.size, None);
    assert_eq!(store_view.resolve_sender(id), Sender::Unchecked);
    let report = store
        .refresh(&network, 0, Selection::Owner(id), || Some(101), |_| {})
        .await
        .unwrap();
    let hash = leaf_hash(event(1));
    assert_eq!(report.audits[0].unknown, vec![(1, hash)]);
    assert_eq!(report.audits[0].status, Status::Verified);
    let prior = store.owners()[&id].audit.freshness;
    assert_eq!((prior.observed, prior.local), (Some(100), Some(101)));
    assert!(store.publication(id, hash).unwrap().current);
    assert!(!store.publication(id, hash).unwrap().confirmed);
    store.begin_recovery(id).unwrap();
    let mut store = ClientStore::open(&path, config.clone()).unwrap();
    let own = &store.owners()[&id];
    assert!(own.restricted() && own.publications[&hash].effective);
    assert_eq!(own.audit.size, None);
    assert_eq!(store.resolve_sender(id), Sender::Unchecked);
    assert!(own.unresolved.contains(&(1, hash)));
    assert_eq!(
        store
            .import_authorizations(id, &BACKUPS.bytes_vec("both"))
            .unwrap(),
        1
    );
    // The quorum qualifies at 100, but the previous local sample was 101.
    for (now, expected) in [(100, Status::ClockError), (401, Status::StaleCheckpoint)] {
        let report = store
            .refresh(&network, 0, Selection::Owner(id), || Some(now), |_| {})
            .await
            .unwrap();
        assert_eq!(report.audits[0].status, expected);
        store = ClientStore::open(&path, config.clone()).unwrap();
        let own = &store.owners()[&id];
        assert_eq!(own.audit.size, Some(2));
        assert_eq!(own.audit.freshness.status, Some(expected));
        assert_eq!(own.audit.freshness.observed, prior.observed);
        assert_eq!(own.audit.freshness.local, prior.local);
        assert!(own.unresolved.contains(&(1, hash)));
        assert!(own.recovery);
    }
    let report = store
        .refresh(&network, 0, Selection::Owner(id), || Some(102), |_| {})
        .await
        .unwrap();
    assert_eq!(report.audits[0].status, Status::Verified);
    assert!(store.publication(id, hash).unwrap().confirmed);
    assert!(!store.owners()[&id].restricted());
    directory.set_size(1);
    assert!(
        store
            .refresh(&network, 0, Selection::All, || Some(103), |_| {})
            .await
            .is_err()
    );
    assert_eq!(
        ClientStore::open(&path, config)
            .unwrap()
            .checkpoint()
            .unwrap(),
        &CHECKPOINTS[1]
    );
}
