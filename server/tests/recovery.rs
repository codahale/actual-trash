//! Recovery across independent log, witness and directory processes.
#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[path = "support/slots.rs"]
mod slots;
#[path = "support/storage.rs"]
pub mod storage;

use actual_trash_keys::{
    Event, Identity,
    tlog::{self, Frontier, leaf_hash},
};
use actual_trash_server::{
    Error,
    storage::{
        Role, Store,
        log::{Limits, Log, Report, Round},
    },
    validating::Service,
};
use key_events::HISTORY;
use std::{fs, path::Path, process::Command, sync::Barrier, thread};
use storage::{LOG, config, header, key, post, router, signed, wire, witness};
use tempfile::tempdir;

fn admit(log: &Log, raw: &[u8]) -> u64 {
    let event = Event::parse(raw).unwrap().verify().unwrap();
    log.admit(&event, Limits::default(), 10).unwrap()
}

fn signer(i: u8) -> Identity {
    Identity::from(key(i).verifying_key())
}

fn confirm(log: &Log, round: &Round, i: u8) {
    assert!(
        log.collect(&round.body, signer(i), &signed(&round.body, i, 100))
            .unwrap()
    );
}

fn publish(log: &Log) -> Round {
    let round = log.prepare(&LOG, false).unwrap().unwrap();
    for i in [1, 2] {
        confirm(log, &round, i);
    }
    round
}

#[tokio::test]
async fn deployment_restarts() {
    const CHILD: &str = "ACTUAL_TRASH_RESTART";
    if let Some(root) = std::env::var_os(CHILD) {
        let root = Path::new(&root);
        let log = Log::open(config(root)).unwrap();
        let round = log.prepare(&LOG, false).unwrap().unwrap();
        assert!(round.recovered);
        let app = router(root, 1);
        let request = log.request(&round, None, false).unwrap().unwrap();
        let (status, reply) = post(&app, request).await;
        assert_eq!(status, 200);
        fs::write(root.join("lost"), reply).unwrap();
        // Exit with both stores open after signing but before collection.
        std::process::exit(73);
    }

    let dir = tempdir().unwrap();
    let root = dir.path();
    let cfg = config(root);
    cfg.initialize().unwrap();
    for i in 1..=3 {
        witness(root, i).initialize(key(i).verifying_key()).unwrap();
    }
    let mut replica =
        Store::create(&root.join("replica"), Role::Directory, cfg.pins().unwrap()).unwrap();
    let entries = [0, 1, 4, 11, 7].map(|i| HISTORY[i].as_slice());
    let mut previous = None;
    let mut start = 0;
    for end in [0, 2, 5] {
        let log = Log::open(cfg.clone()).unwrap();
        for (i, raw) in entries.iter().enumerate().take(end).skip(start) {
            assert_eq!(admit(&log, raw), i as u64);
        }
        let reserved = log.prepare(&LOG, false).unwrap().unwrap();
        let request = log.request(&reserved, None, false).unwrap().unwrap();
        if end == 2 {
            assert_eq!(admit(&log, entries[2]), 2);
        }
        drop(log);
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "deployment_restarts"])
            .env(CHILD, root)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(73));

        let log = Log::open(cfg.clone()).unwrap();
        let round = log.prepare(&LOG, false).unwrap().unwrap();
        assert_eq!(round.body, reserved.body);
        assert_eq!(log.request(&round, None, false).unwrap().unwrap(), request);
        let probe = log.request(&round, Some(0), true).unwrap().unwrap();
        let (status, cached) = post(&router(root, 1), probe).await;
        assert_eq!(status, 200);
        assert_eq!(cached.as_ref(), fs::read(root.join("lost")).unwrap());
        assert!(log.collect(&round.body, signer(1), &cached).unwrap());
        drop(log);

        let log = Log::open(cfg.clone()).unwrap();
        let partial = log.prepare(&LOG, false).unwrap().unwrap();
        assert_eq!(partial.signed, [signer(1)].into_iter().collect());
        assert_eq!(
            log.snapshot().unwrap().map(|s| s.certificate().to_vec()),
            previous
        );
        let peer = if end == 5 { 3 } else { 2 };
        let app = router(root, peer);
        if peer == 3 {
            // This witness missed all prior checkpoints.
            let (status, hint) = post(&app, request).await;
            assert_eq!(status, 409);
            assert_eq!(hint.as_ref(), 0u64.to_be_bytes());
        }
        let full = log.request(&partial, Some(0), false).unwrap().unwrap();
        let (code, response) = post(&app, full).await;
        assert_eq!(code, 200);
        assert!(log.collect(&partial.body, signer(peer), &response).unwrap());
        let current = log.snapshot().unwrap().unwrap();
        let cert = current.certificate();
        assert_eq!(
            cfg.pins().unwrap().verify(cert).unwrap().body(),
            &round.body
        );
        replica
            .replay(cert, start as u64, &entries[start..end], &[], 100)
            .unwrap();
        let mirror = replica.reader().current().unwrap().unwrap();
        assert_eq!(mirror.body(), current.body());
        assert_eq!(mirror.frontier(), current.frontier());
        previous = Some(cert.to_vec());
        start = end;
    }

    let cert = previous.unwrap();
    let mut fresh =
        Store::create(&root.join("fresh"), Role::Directory, cfg.pins().unwrap()).unwrap();
    fresh.replay(&cert, 0, &entries, &[], 100).unwrap();
    let full = fresh.reader().current().unwrap().unwrap();
    let mirror = replica.reader().current().unwrap().unwrap();
    let owner = Event::parse(entries[0]).unwrap().identity();
    assert_eq!(full.body(), mirror.body());
    assert_eq!(full.leaf(owner).unwrap(), mirror.leaf(owner).unwrap());
    assert_eq!(full.interval(0, 5).unwrap(), entries.concat());
    assert_eq!(
        cfg.audit(Some(&cert)).unwrap(),
        Report {
            admitted: 5,
            published: Some(5),
            pending: None
        }
    );
}

#[test]
fn concurrent_admission_and_stale_publisher() {
    let dir = tempdir().unwrap();
    let cfg = config(dir.path());
    cfg.initialize().unwrap();
    let log = Log::open(cfg.clone()).unwrap();
    let barrier = Barrier::new(2);
    let submit = || {
        barrier.wait();
        admit(&log, &HISTORY[0])
    };
    thread::scope(|s| {
        let other = s.spawn(submit);
        assert_eq!(submit(), 0);
        assert_eq!(other.join().unwrap(), 0);
    });
    let genesis = publish(&log);
    let first = log.prepare(&LOG, false).unwrap().unwrap();
    confirm(&log, &first, 1);
    assert_eq!(admit(&log, &HISTORY[1]), 1);
    drop(log);
    let log = Log::open(cfg.clone()).unwrap();
    let retry = log.prepare(&LOG, false).unwrap().unwrap();
    assert_eq!(retry.body, first.body);
    assert_eq!(retry.signed, [signer(1)].into_iter().collect());
    confirm(&log, &retry, 2);
    let frozen = log.snapshot().unwrap().unwrap();
    assert_eq!(frozen.event(0).unwrap(), HISTORY[0]);
    assert!(frozen.event(1).is_err());
    assert!(log.request(&first, None, false).unwrap().is_none());
    confirm(&log, &genesis, 3);
    assert_eq!(
        log.snapshot().unwrap().unwrap().certificate(),
        frozen.certificate()
    );
    let second = publish(&log);
    assert_eq!(second.body.tree_size(), 2);
    assert!(frozen.event(1).is_err());
    assert_eq!(
        log.snapshot().unwrap().unwrap().event(1).unwrap(),
        HISTORY[1]
    );
}

#[test]
fn admission_beyond_a_partial_round_survives_process_exit() {
    const CHILD: &str = "ACTUAL_TRASH_UNPUBLISHED";
    if let Some(root) = std::env::var_os(CHILD) {
        let log = Log::open(config(Path::new(&root))).unwrap();
        admit(&log, &HISTORY[0]);
        let target = log.prepare(&LOG, false).unwrap().unwrap();
        confirm(&log, &target, 1);
        admit(&log, &HISTORY[1]);
        std::process::exit(74);
    }
    let dir = tempdir().unwrap();
    let cfg = config(dir.path());
    cfg.initialize().unwrap();
    publish(&Log::open(cfg.clone()).unwrap());
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "admission_beyond_a_partial_round_survives_process_exit",
        ])
        .env(CHILD, dir.path())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(74));
    assert_eq!(
        cfg.audit(None).unwrap(),
        Report {
            admitted: 2,
            published: Some(0),
            pending: Some(1)
        }
    );
    let log = Log::open(cfg.clone()).unwrap();
    assert_eq!(admit(&log, &HISTORY[1]), 1);
    let target = log.prepare(&LOG, false).unwrap().unwrap();
    assert!(target.recovered);
    assert_eq!(target.signed, [signer(1)].into_iter().collect());
    confirm(&log, &target, 2);
    assert_eq!(log.snapshot().unwrap().unwrap().body().tree_size(), 1);
    assert_eq!(publish(&log).body.tree_size(), 2);
}

#[test]
fn initialization_refuses_either_surviving_record() {
    for lose_primary in [false, true] {
        let dir = tempdir().unwrap();
        let log = config(dir.path());
        let pair = witness(dir.path(), 1);
        let own = key(1);
        let check = |primary: &Path, independent: &Path, init: &dyn Fn() -> Result<(), Error>| {
            init().unwrap();
            let (lost, surviving) = if lose_primary {
                (primary, independent)
            } else {
                (independent, primary)
            };
            let original = fs::read(surviving).unwrap();
            fs::remove_file(lost).unwrap();
            assert!(init().is_err());
            assert!(!lost.try_exists().unwrap(), "recreated {}", lost.display());
            assert!(fs::read(surviving).unwrap() == original);
        };
        check(&pair.primary, &pair.independent, &|| {
            pair.initialize(own.verifying_key())
        });
        check(&log.db, &log.independent, &|| log.initialize());
    }
}

#[test]
fn initialization_binds_roles_keys_and_policy() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let cfg = config(root);
    let mut invalid = cfg.clone();
    invalid.threshold = 0;
    assert!(invalid.initialize().is_err());
    assert!(!cfg.db.exists());
    assert!(Log::open(cfg.clone()).is_err());
    cfg.initialize().unwrap();
    assert!(cfg.initialize().is_err());
    let mut reordered = cfg.clone();
    reordered.witnesses.reverse();
    let active = Log::open(reordered).unwrap();
    assert!(Log::open(cfg.clone()).is_err());
    assert!(cfg.audit(None).is_err());
    drop(active);
    let mut changed = cfg.clone();
    changed.threshold = 3;
    assert!(matches!(Log::open(changed), Err(Error::Configuration)));
    let mut wrong = cfg.clone();
    wrong.log = key(99).verifying_key().clone();
    assert!(matches!(Log::open(wrong), Err(Error::Configuration)));
    assert!(matches!(
        Store::open(&cfg.db, Role::Directory, cfg.pins().unwrap()),
        Err(Error::Configuration)
    ));
    let w = witness(root, 1);
    assert!(w.initialize(key(88).verifying_key()).is_err());
    w.initialize(key(1).verifying_key()).unwrap();
    assert!(w.export(key(2).verifying_key()).is_err());
    let mut bytes = fs::read(&w.primary).unwrap();
    bytes[4] ^= 1;
    slots::rechecksum_first(&mut bytes);
    fs::write(&w.primary, &bytes).unwrap();
    assert!(matches!(
        w.export(key(1).verifying_key()),
        Err(Error::Schema)
    ));
    assert_eq!(fs::read(&w.primary).unwrap(), bytes);
}

#[test]
fn inconsistent_log_records_fail_closed() {
    let dir = tempdir().unwrap();
    let cfg = config(dir.path());
    cfg.initialize().unwrap();
    let log = Log::open(cfg.clone()).unwrap();
    publish(&log);
    admit(&log, &HISTORY[1]);
    drop(log);
    let backup = fs::read(&cfg.db).unwrap();
    let log = Log::open(cfg.clone()).unwrap();
    let target = log.prepare(&LOG, false).unwrap().unwrap();
    confirm(&log, &target, 1);
    admit(&log, &HISTORY[11]);
    let guard = fs::read(&cfg.independent).unwrap();
    let mut changed = guard.clone();
    slots::conflict_first_record(&mut changed);
    fs::write(&cfg.independent, &changed).unwrap();
    assert!(matches!(log.snapshot(), Err(Error::Stale)));
    fs::write(&cfg.independent, &guard).unwrap();
    assert!(log.snapshot().is_err());
    assert!(
        log.collect(&target.body, signer(2), &signed(&target.body, 2, 100))
            .is_err()
    );
    drop(log);

    let current = fs::read(&cfg.db).unwrap();
    fs::write(&cfg.db, &backup).unwrap();
    assert!(matches!(Log::open(cfg.clone()), Err(Error::Rollback)));
    assert!(cfg.audit(None).is_err());
    assert_eq!(fs::read(&cfg.independent).unwrap(), guard);
    fs::write(&cfg.db, current).unwrap();
    fs::write(&cfg.independent, &changed).unwrap();
    assert!(Log::open(cfg.clone()).is_err());
    assert_eq!(fs::read(&cfg.independent).unwrap(), changed);
    fs::write(&cfg.independent, guard).unwrap();
    let log = Log::open(cfg).unwrap();
    confirm(&log, &target, 2);
    assert_eq!(log.snapshot().unwrap().unwrap().body(), &target.body);
    assert_eq!(admit(&log, &HISTORY[11]), 1);
}

#[tokio::test]
async fn concurrent_advance_and_renewal_serialize_at_the_current_body() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let cfg = witness(root, 3);
    cfg.initialize(key(3).verifying_key()).unwrap();
    let app = router(root, 3);
    assert!(Service::open(key(3), vec![witness(root, 3)]).is_err());
    let genesis = header(0, 0, false);
    let (a, b) = tokio::join!(post(&app, genesis.clone()), post(&app, genesis.clone()));
    assert_eq!(a.0, 200);
    assert_eq!(a, b);
    let (renewal, advance) = tokio::join!(post(&app, genesis), post(&app, wire(0, 1, None, false)));
    assert!(renewal == a || renewal.0 == 422);
    assert_eq!(advance.0, 200);
    drop(app);
    let app = router(root, 3);
    assert_eq!(post(&app, header(1, 1, false)).await, advance);
    assert_eq!(post(&app, header(0, 0, false)).await.0, 422);
}

#[tokio::test]
async fn witness_refuses_changed_state_and_previously_valid_backups() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let cfg = witness(root, 3);
    cfg.initialize(key(3).verifying_key()).unwrap();
    let initial = fs::read(&cfg.primary).unwrap();
    let app = router(root, 3);
    assert_eq!(post(&app, wire(0, 1, None, false)).await.0, 200);
    let latest = fs::read(&cfg.primary).unwrap();
    fs::write(&cfg.primary, &initial).unwrap();
    assert_eq!(post(&app, header(1, 1, false)).await.0, 503);
    fs::write(&cfg.primary, &latest).unwrap();
    assert_eq!(post(&app, wire(1, 2, None, false)).await.0, 503);
    drop(app);
    fs::write(&cfg.primary, &initial).unwrap();
    assert!(matches!(
        cfg.export(key(3).verifying_key()),
        Err(Error::Rollback)
    ));
    assert_eq!(fs::read(&cfg.primary).unwrap(), initial);

    // Losing the signed slot must not revive the unsigned record at the
    // same size when the independent file already attests the signature.
    let mut lost = latest;
    lost[1000] ^= 1;
    fs::write(&cfg.primary, &lost).unwrap();
    assert!(matches!(
        cfg.export(key(3).verifying_key()),
        Err(Error::Rollback)
    ));
    assert_eq!(fs::read(&cfg.primary).unwrap(), lost);
}

#[tokio::test]
async fn interrupted_slot_writes_recover_only_the_attested_history() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let cfg = witness(root, 3);
    let own = key(3);
    cfg.initialize(own.verifying_key()).unwrap();
    let read = || {
        (
            fs::read(&cfg.primary).unwrap(),
            fs::read(&cfg.independent).unwrap(),
        )
    };
    let write = |p: &[u8], r: &[u8]| {
        fs::write(&cfg.primary, p).unwrap();
        fs::write(&cfg.independent, r).unwrap();
    };
    let reopen = || cfg.export(own.verifying_key());
    let genesis = read();
    let empty = reopen().unwrap();
    let (code, reply) = post(&router(root, 3), wire(0, 1, None, false)).await;
    assert_eq!(code, 200);
    let signed = read();
    let complete = reopen().unwrap();
    assert!(complete.ends_with(&reply));
    // The signed image contains generation two and its unsigned predecessor.
    // Rebuild the pair just after installation, before the signature commit.
    let mut advanced = genesis.clone();
    for (old, new) in [(&mut advanced.0, &signed.0), (&mut advanced.1, &signed.1)] {
        let middle = new.len() / 2;
        old[middle..].copy_from_slice(&new[middle..]);
    }
    write(&advanced.0, &advanced.1);
    let installed = reopen().unwrap();
    assert_ne!(installed, empty);
    assert!(!installed.ends_with(&reply));
    for (old, next, slot, before, after) in [
        (&genesis, &advanced, 1, &empty, &installed),
        (&advanced, &signed, 0, &installed, &complete),
    ] {
        for primary in [true, false] {
            let (mut p, mut r) = if primary {
                old.clone()
            } else {
                (next.0.clone(), old.1.clone())
            };
            let (data, new) = if primary {
                (&mut p, &next.0)
            } else {
                (&mut r, &next.1)
            };
            let size = data.len() / 2;
            let cut = slot * size..slot * size + size / 2;
            data[cut.clone()].copy_from_slice(&new[cut]);
            write(&p, &r);
            if primary {
                assert_eq!(&reopen().unwrap(), before);
            } else {
                assert_eq!(&reopen().unwrap(), after);
                assert_eq!(&read(), next);
            }
        }
    }
    let mut premature = genesis.1.clone();
    let middle = premature.len() / 2;
    premature[middle] = advanced.1[middle];
    write(&genesis.0, &premature);
    assert!(matches!(reopen(), Err(Error::Rollback)));
    write(&signed.0, &genesis.1);
    assert!(matches!(reopen(), Err(Error::Rollback)));
    // During repair even the older independent attestation must agree.
    let mut conflict = advanced.1.clone();
    slots::conflict_first_record(&mut conflict);
    write(&signed.0, &conflict);
    assert!(matches!(reopen(), Err(Error::Rollback)));
    assert_eq!(read().1, conflict);
    let (mut p, mut r) = signed;
    p[5] ^= 1;
    r[5] ^= 1;
    write(&p, &r);
    assert!(matches!(reopen(), Err(Error::Rollback)));
}

#[test]
fn unsigned_tree_exhaustion_preserves_the_full_frontier() {
    let mut frontier = Frontier::restore(u64::MAX - 1, &[[7; 64]; 63]).unwrap();
    frontier.append(leaf_hash(&HISTORY[11])).unwrap();
    assert_eq!(frontier.size(), u64::MAX);
    let full = frontier.clone();
    assert_eq!(
        frontier.append(leaf_hash(&HISTORY[0])),
        Err(tlog::Error::TreeFull)
    );
    assert_eq!(frontier, full);
}

#[test]
fn replay_width_boundary_keeps_the_last_event_private_until_installation() {
    // Replay retains repeated occurrences, including history-only ones.
    let mut indices = vec![0; 256];
    indices.push(11);
    let (target, cert) = storage::certify(&indices);
    let initial = &HISTORY[0];
    let last = &HISTORY[11];
    let dir = tempdir().unwrap();
    let cfg = config(dir.path());
    let path = dir.path().join("replica");
    let mut replica = Store::create(&path, Role::Directory, cfg.pins().unwrap()).unwrap();
    let proof = leaf_hash(last);
    replica
        .replay(&cert, 0, &[initial.as_slice(); 256], &[proof], 100)
        .unwrap();
    assert!(replica.reader().current().unwrap().is_none());
    let (_, prefix, _) = replica.pending().unwrap().unwrap();
    assert_eq!(prefix.size(), 256);
    drop(replica);
    let mut replica = Store::open(&path, Role::Directory, cfg.pins().unwrap()).unwrap();
    assert!(replica.reader().current().unwrap().is_none());
    replica.replay(&cert, 256, &[last], &[], 101).unwrap();
    let view = replica.reader().current().unwrap().unwrap();
    assert_eq!(view.body(), &target);
    assert_eq!(view.roots(0, 256).unwrap(), [prefix.root()]);
    let mut expected = initial.repeat(256);
    assert_eq!(view.interval(0, 256).unwrap(), expected);
    expected.extend(proof);
    assert_eq!(view.interval(0, 257).unwrap(), expected);
    assert_eq!(
        view.interval(255, 257).unwrap(),
        [initial.as_slice(), last].concat()
    );
    assert_eq!(view.interval(256, 257).unwrap(), *last);
    assert_eq!(view.find(initial).unwrap(), Some(0));
}
