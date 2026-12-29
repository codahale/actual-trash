#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;

use actual_trash_keys::{
    State,
    checkpoint::{self, Signature, WitnessPolicy},
    client::{Client, Freshness, Reply},
    log,
    tlog::{self, Frontier},
};
use actual_trash_server::{Error, LogStore, WitnessStore};
use key_events::{
    checkpoints::{DATA, VECTORS},
    client::{HISTORY, new_client, witness},
    server::policy,
    vector::Vector,
};
use rusqlite::{Connection, params};
use std::{path::Path, process::Command, sync::Barrier, thread};
use tempfile::tempdir;
use verified_garbage::{hashes::sha512::Sha512, mldsa87::SigningKey87};

const LOG: Vector = Vector(include_str!("../../vectors/log-server.txt"));
const RECOVERY: Vector = Vector(include_str!("../../vectors/storage-recovery.txt"));

fn open_log(root: &Path) -> LogStore<'static> {
    LogStore::open(root.join("log"), &DATA.log, policy()).unwrap()
}

fn open_witness(root: &Path, i: usize) -> WitnessStore<'static> {
    WitnessStore::open(root.join(format!("w{i}")), &DATA.log, &DATA.keys[i]).unwrap()
}

fn digest(bytes: &[u8], name: &str) {
    assert_eq!(Sha512::digest(bytes), RECOVERY.bytes(name));
}

fn log_signature(cp: &[u8]) -> Signature {
    cp[136..4763].try_into().unwrap()
}

fn freshen(client: &mut Client<'_>, root: &Path, n: usize) {
    let log = open_log(root);
    let cp = log.get("/checkpoint").unwrap();
    let mut round = client.begin(&cp).unwrap();
    for i in [0, 2] {
        let response = open_witness(root, i).last_signed().unwrap().unwrap();
        round = round.observe(witness(i), Reply::Direct(&response)).unwrap();
    }
    let mut ingest = round.checks(None).unwrap().verify(|_| None).unwrap();
    let tile = ingest.next_tile().unwrap();
    assert_eq!((tile.index(), tile.width()), (0, n));
    let bytes = log.get(&format!("/tile/entries/0.p/{n}")).unwrap();
    for chunk in bytes.chunks(127) {
        ingest.feed(chunk).unwrap();
    }
    let report = ingest.finish_tile().unwrap().commit(100, |_| true).unwrap();
    assert!(report.invalid_entries.is_empty());
    assert_eq!(client.snapshot().freshness, Some(Freshness::Verified));
    assert_eq!(client.snapshot().checkpoint.as_ref(), Some(&cp));
}

// Exit inside the signer, without running destructors or closing SQLite.
// The parent must be able to recover the WAL and acquire the witness lock.
fn interrupt_witness(root: &Path, n: usize, i: usize) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "deployment_restarts"])
        .env("ACTUAL_TRASH_TEST_WITNESS_DIR", root)
        .env("ACTUAL_TRASH_TEST_SIZE", n.to_string())
        .env("ACTUAL_TRASH_TEST_INDEX", i.to_string())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(73));
}

#[test]
fn deployment_restarts() {
    if let Some(root) = std::env::var_os("ACTUAL_TRASH_TEST_WITNESS_DIR") {
        let root = Path::new(&root);
        let i = std::env::var("ACTUAL_TRASH_TEST_INDEX")
            .unwrap()
            .parse()
            .unwrap();
        let n = std::env::var("ACTUAL_TRASH_TEST_SIZE").unwrap();
        let mut server = open_witness(root, i);
        let log = open_log(root);
        let mut wire = log.request(witness(i), None).unwrap();
        if n == "5" {
            assert!(matches!(
                server.cosign(&wire, |_, _| panic!()),
                Err(Error::Witness(checkpoint::Error::Stale(2)))
            ));
            wire = log
                .request(witness(i), Some(&LOG.bytes_vec("stale_2")))
                .unwrap();
            assert_eq!(wire, LOG.bytes_vec("cosign_2_5"));
        }
        server
            .cosign(&wire, |message, _| {
                assert_eq!(message, RECOVERY.bytes_vec(&format!("body_{n}")));
                std::process::exit(73)
            })
            .unwrap();
        panic!("unexpected cached signature");
    }
    let dir = tempdir().unwrap();
    let root = dir.path();
    LogStore::create(root.join("log"), &DATA.log, policy()).unwrap();
    for i in [0, 2] {
        WitnessStore::create(root.join(format!("w{i}")), &DATA.log, &DATA.keys[i]).unwrap();
    }
    let mut returning = new_client();
    let mut previous = None;
    for (n, entries) in [(2, &[0, 1][..]), (5, &[5, 8, 7][..])] {
        for &index in entries {
            open_log(root).submit(&HISTORY.entries[index]).unwrap();
        }
        let cp = LOG.bytes_vec(&format!("checkpoint_{n}"));
        assert!(
            !open_log(root)
                .begin(|msg, ctx| {
                    assert_eq!(msg, &cp[..136]);
                    assert_eq!(ctx, b"actual-trash-v1 sig:log:checkpoint");
                    Some(log_signature(&cp))
                })
                .unwrap()
        );
        for (slot, i) in [2, 0].into_iter().enumerate() {
            let publisher = open_log(root).publisher().unwrap();
            let name = if slot == 0 { "pending" } else { "partial" };
            digest(
                publisher.snapshot().pending.unwrap(),
                &format!("{name}_{n}"),
            );
            assert_eq!(publisher.outstanding().count(), 3 - slot);
            assert!(publisher.outstanding().any(|id| id == witness(i)));
            let initial = publisher.initial_request().unwrap();
            for id in publisher.outstanding() {
                assert_eq!(
                    initial,
                    publisher
                        .request(id, None, |_| panic!("unexpected proof"))
                        .unwrap()
                );
            }
            match open_log(root).get("/checkpoint") {
                Ok(bytes) => assert_eq!(Some(&bytes), previous.as_ref()),
                Err(Error::Log(log::Error::NotFound)) => assert!(previous.is_none()),
                other => panic!("{other:?}"),
            }

            interrupt_witness(root, n, i);
            let state = open_witness(root, i).state().unwrap();
            assert_eq!(
                state.last_body().as_bytes().as_slice(),
                RECOVERY.bytes_vec(&format!("body_{n}"))
            );
            if n == 2 {
                assert!(state.last_signed().is_none());
            } else {
                digest(state.last_signed().unwrap(), &format!("get_w{i}_2"));
            }
            let retry = open_log(root)
                .request(witness(i), Some(&(n as u64).to_be_bytes()))
                .unwrap();
            digest(&retry, &format!("retry_{n}"));
            let start = 4765 + slot * 4691 + 64;
            let sig = open_witness(root, i)
                .cosign(&retry, |msg, ctx| {
                    assert_eq!(msg, &cp[..136]);
                    assert_eq!(ctx, b"actual-trash-v1 sig:log:witness");
                    Some(cp[start..start + 4627].try_into().unwrap())
                })
                .unwrap();
            let response = open_witness(root, i).last_signed().unwrap().unwrap();
            digest(&response, &format!("get_w{i}_{n}"));
            // Lose the POST response after commit, then recover it without invoking the signer.
            let cached = open_witness(root, i)
                .cosign(&retry, |_, _| panic!("signed twice"))
                .unwrap();
            assert_eq!(cached, sig);
            assert_eq!(
                open_log(root).accept(witness(i), &cached).unwrap(),
                slot == 1
            );
        }
        assert_eq!(open_log(root).get("/checkpoint").unwrap(), cp);
        assert!(open_log(root).publisher().unwrap().pending().is_none());
        previous = Some(cp);
        freshen(&mut returning, root, n);
    }
    let mut fresh = new_client();
    freshen(&mut fresh, root, 5);
    assert_eq!(fresh.snapshot(), returning.snapshot());
    assert_eq!(
        fresh.snapshot().frontier,
        open_log(root).frontier().unwrap()
    );
    for id in [HISTORY.owner, HISTORY.peer] {
        assert_eq!(fresh.snapshot().identities[&id], State::Revoked);
        assert_eq!(open_log(root).identity(id).unwrap(), Some(State::Revoked));
    }
}

#[test]
fn concurrent_admission_and_stale_publisher() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut log = LogStore::create(root.join("log"), &DATA.log, policy()).unwrap();
    let barrier = Barrier::new(2);
    let append = || {
        let mut writer = open_log(root);
        let proposal = writer.prepare(&HISTORY.entries[0]).unwrap();
        barrier.wait();
        writer.commit(proposal)
    };
    let results = thread::scope(|scope| {
        let other = scope.spawn(append);
        [append(), other.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results.iter().any(|r| matches!(
        r,
        Err(Error::Log(log::Error::Event(
            actual_trash_keys::Error::Conflict
        )))
    )));
    assert_eq!(log.frontier().unwrap().size(), 1);
    log.submit(&HISTORY.entries[1]).unwrap();
    let cp = LOG.bytes_vec("checkpoint_2");
    let result = log.begin(|_, _| {
        // A second process wins the race while the first signer is busy.
        let mut other = open_log(root);
        other.begin(|_, _| Some(log_signature(&cp))).unwrap();
        other.accept(witness(2), &cp[4829..9456]).unwrap();
        other.submit(&HISTORY.entries[5]).unwrap();
        Some(log_signature(&cp))
    });
    assert!(matches!(result, Err(Error::Stale)));
    let publisher = log.publisher().unwrap();
    digest(publisher.snapshot().pending.unwrap(), "partial_2");
    assert_eq!(log.frontier().unwrap().size(), 3);
    assert!(
        log.accept(witness(0), cp.last_chunk::<4627>().unwrap())
            .unwrap()
    );
    assert_eq!(open_log(root).get("/checkpoint").unwrap(), cp);
}

#[test]
fn concurrent_witnesses_return_one_committed_signature() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    WitnessStore::create(root.join("w0"), &DATA.log, &DATA.keys[0]).unwrap();
    let barrier = Barrier::new(2);
    let request = || {
        let mut writer = open_witness(root, 0);
        let mut called = false;
        barrier.wait();
        let sig = writer
            .cosign(DATA.request(0, 0), |_, _| {
                called = true;
                assert!(open_witness(root, 0).last_signed().unwrap().is_none());
                Some(DATA.signatures[0].as_slice().try_into().unwrap())
            })
            .unwrap();
        assert_eq!(sig.as_slice(), DATA.signatures[0]);
        called
    };
    thread::scope(|scope| {
        let other = scope.spawn(request);
        assert_ne!(request(), other.join().unwrap());
    });
    let previous = open_witness(root, 0).last_signed().unwrap().unwrap();
    let mut writer = open_witness(root, 0);
    writer
        .cosign(DATA.request(0, 1), |_, _| {
            let reader = open_witness(root, 0);
            assert_eq!(reader.state().unwrap().last_body(), DATA.bodies[1]);
            assert_eq!(reader.last_signed().unwrap().unwrap(), previous);
            Some(DATA.signatures[1].as_slice().try_into().unwrap())
        })
        .unwrap();
    assert_ne!(writer.last_signed().unwrap().unwrap(), previous);
}

#[test]
fn failed_append_and_unconfirmed_commit_leave_no_partial_rows() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let path = root.join("log");
    let mut log = LogStore::create(&path, &DATA.log, policy()).unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER interrupt BEFORE UPDATE OF size ON head
        BEGIN SELECT RAISE(ABORT, 'append interrupted'); END;",
    )
    .unwrap();
    assert!(matches!(
        log.submit(&HISTORY.entries[0]),
        Err(Error::Sql(_))
    ));
    assert_eq!(open_log(root).frontier().unwrap(), Frontier::default());
    assert!(log.identity(HISTORY.owner).unwrap().is_none());
    // Deferred constraint failure exercises SQLite's COMMIT error path.
    db.execute_batch(
        "DROP TRIGGER interrupt;
        CREATE TABLE delayed (id INTEGER REFERENCES head(singleton) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER interrupt AFTER UPDATE OF size ON head
        BEGIN INSERT INTO delayed VALUES(2); END;",
    )
    .unwrap();
    assert!(matches!(
        log.submit(&HISTORY.entries[0]),
        Err(Error::CommitUnknown(_))
    ));
    drop(log);
    let mut log = open_log(root);
    assert_eq!(log.frontier().unwrap(), Frontier::default());
    assert!(log.identity(HISTORY.owner).unwrap().is_none());
    assert_eq!(
        db.query_row("SELECT count(*) FROM tiles", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    db.execute_batch("DROP TRIGGER interrupt").unwrap();
    log.submit(&HISTORY.entries[0]).unwrap();
    assert_eq!(open_log(root).frontier().unwrap().size(), 1);
}

#[test]
fn witness_checks_both_writes_and_never_returns_an_unsaved_signature() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("w0");
    let mut server = WitnessStore::create(&path, &DATA.log, &DATA.keys[0]).unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER interrupt BEFORE UPDATE OF body ON witness
        BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    assert!(matches!(
        server.cosign(DATA.request(0, 1), |_, _| panic!("premature signature")),
        Err(Error::Stale)
    ));
    assert_eq!(server.state().unwrap().last_body(), DATA.bodies[0]);
    db.execute_batch(
        "DROP TRIGGER interrupt;
        CREATE TRIGGER interrupt BEFORE UPDATE OF last_signed ON witness
        BEGIN SELECT RAISE(ABORT, 'response interrupted'); END;",
    )
    .unwrap();
    let sign = |_: &[u8], _: &[u8]| Some(DATA.signatures[1].as_slice().try_into().unwrap());
    assert!(matches!(
        server.cosign(DATA.request(0, 1), sign),
        Err(Error::Sql(_))
    ));
    drop(server);
    db.execute_batch("DROP TRIGGER interrupt").unwrap();
    let mut server = open_witness(dir.path(), 0);
    assert_eq!(server.state().unwrap().last_body(), DATA.bodies[1]);
    assert!(server.last_signed().unwrap().is_none());
    server.cosign(DATA.request(1, 1), sign).unwrap();
    // A stale writer must not replace a different durable response.
    let previous = server.last_signed().unwrap();
    let result = server.cosign(DATA.request(1, 2), |_, _| {
        db.execute(
            "UPDATE witness SET body = ?, log_sig = ?",
            params![
                DATA.bodies[3].as_bytes(),
                DATA.request(0, 3).last_chunk::<4627>().unwrap()
            ],
        )
        .unwrap();
        Some(DATA.signatures[2].as_slice().try_into().unwrap())
    });
    assert!(matches!(result, Err(Error::Stale)));
    assert_eq!(server.last_signed().unwrap(), previous);
    assert_eq!(server.state().unwrap().last_body(), DATA.bodies[3]);
}

#[test]
fn initialization_binds_role_keys_policy_and_schema() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("log");
    assert!(matches!(
        LogStore::create(&path, &DATA.keys[0], policy()),
        Err(Error::Configuration)
    ));
    assert!(matches!(
        WitnessStore::create(&path, &DATA.log, &DATA.log),
        Err(Error::Configuration)
    ));
    assert!(!path.exists());
    assert!(LogStore::open(&path, &DATA.log, policy()).is_err());
    assert!(!path.exists());
    LogStore::create(&path, &DATA.log, policy()).unwrap();
    assert!(LogStore::create(&path, &DATA.log, policy()).is_err());
    let reordered = WitnessPolicy::new(DATA.keys.iter().rev(), 2, 0).unwrap();
    LogStore::open(&path, &DATA.log, reordered).unwrap();
    let changed = WitnessPolicy::new(&DATA.keys, 3, 1).unwrap();
    assert!(matches!(
        LogStore::open(&path, &DATA.log, changed),
        Err(Error::Configuration)
    ));
    assert!(matches!(
        LogStore::open(&path, &DATA.keys[0], policy()),
        Err(Error::Configuration)
    ));
    assert!(matches!(
        WitnessStore::open(&path, &DATA.log, &DATA.keys[0]),
        Err(Error::Configuration)
    ));
    let db = Connection::open(&path).unwrap();
    db.execute_batch("PRAGMA user_version = 3").unwrap();
    assert!(matches!(
        LogStore::open(&path, &DATA.log, policy()),
        Err(Error::Schema)
    ));

    let path = dir.path().join("w0");
    WitnessStore::create(&path, &DATA.log, &DATA.keys[0]).unwrap();
    assert!(matches!(
        WitnessStore::open(&path, &DATA.log, &DATA.keys[1]),
        Err(Error::Configuration)
    ));
    assert!(matches!(
        WitnessStore::open(&path, &DATA.keys[1], &DATA.keys[0]),
        Err(Error::Configuration)
    ));
    Connection::open(&path)
        .unwrap()
        .execute_batch("PRAGMA user_version = 2")
        .unwrap();
    assert!(matches!(
        WitnessStore::open(&path, &DATA.log, &DATA.keys[0]),
        Err(Error::Schema)
    ));
    let path = dir.path().join("truncated");
    std::fs::File::create_new(&path).unwrap();
    assert!(WitnessStore::open(&path, &DATA.log, &DATA.keys[0]).is_err());
    assert!(WitnessStore::create(&path, &DATA.log, &DATA.keys[0]).is_err());
}

#[test]
fn inconsistent_records_fail_closed() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("log");
    let mut log = LogStore::create(&path, &DATA.log, policy()).unwrap();
    log.submit(&HISTORY.entries[0]).unwrap();
    log.submit(&HISTORY.entries[1]).unwrap();
    let db = Connection::open(&path).unwrap();
    // A valid log signature over a different two-leaf tree cannot be resumed.
    let fork = [&DATA.request(0, 2)[9..], &[0, 0]].concat();
    db.execute("UPDATE head SET pending = ?", [&fork]).unwrap();
    assert_eq!(log.publisher().unwrap().pending(), Some(DATA.bodies[2]));
    for path in ["/checkpoint", "/tile/entries/0.p/2", "/tile/0.p/2"] {
        assert!(matches!(log.get(path), Err(Error::Corrupt)));
    }
    assert!(matches!(log.request(witness(0), None), Err(Error::Corrupt)));
    assert!(matches!(log.accept(witness(0), &[]), Err(Error::Corrupt)));
    assert!(matches!(
        LogStore::open(&path, &DATA.log, policy()),
        Err(Error::Corrupt)
    ));
    db.execute_batch("UPDATE head SET published = NULL, pending = zeroblob(4765)")
        .unwrap();
    assert!(matches!(log.publisher(), Err(Error::Corrupt)));
    db.execute_batch(
        "UPDATE head SET pending = NULL;
        DELETE FROM tiles WHERE level = -1 AND slot = 1",
    )
    .unwrap();
    assert!(matches!(
        log.get("/tile/entries/0.p/2"),
        Err(Error::Corrupt)
    ));
    db.execute_batch("UPDATE head SET roots = zeroblob(64)")
        .unwrap();
    assert!(matches!(
        LogStore::open(&path, &DATA.log, policy()),
        Err(Error::Corrupt)
    ));

    let path = dir.path().join("w0");
    let mut writer = WitnessStore::create(&path, &DATA.log, &DATA.keys[0]).unwrap();
    writer
        .cosign(DATA.request(0, 1), |_, _| {
            Some(DATA.signatures[1].as_slice().try_into().unwrap())
        })
        .unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute_batch("UPDATE witness SET last_signed = zeroblob(9390)")
        .unwrap();
    assert!(matches!(writer.last_signed(), Err(Error::Corrupt)));
    db.execute_batch("UPDATE witness SET last_signed = NULL, log_sig = NULL")
        .unwrap();
    assert!(matches!(
        WitnessStore::open(&path, &DATA.log, &DATA.keys[0]),
        Err(Error::Corrupt)
    ));
    db.execute_batch("UPDATE witness SET log_sig = zeroblob(4627)")
        .unwrap();
    assert!(matches!(
        WitnessStore::open(&path, &DATA.log, &DATA.keys[0]),
        Err(Error::Corrupt)
    ));
}

#[test]
fn unsigned_counters_and_tree_exhaustion() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let path = root.join("log");
    LogStore::create(&path, &DATA.log, policy()).unwrap();
    let db = Connection::open(&path).unwrap();
    // Synthesize the frontier immediately before the final available slot.
    let size = u64::MAX - 1;
    let mut frontier = Frontier::restore(size, &[[7; 64]; 63]).unwrap();
    db.execute(
        "UPDATE head SET size = ?, roots = ?, root = ?",
        params![
            size.to_be_bytes(),
            frontier.roots().as_flattened(),
            frontier.root()
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO identities VALUES(?, ?, NULL, ?)",
        params![HISTORY.owner.as_bytes(), u64::MAX.to_be_bytes(), [3u8; 64]],
    )
    .unwrap();
    let mut log = open_log(root);
    assert_eq!(log.frontier().unwrap(), frontier);
    assert!(matches!(
        log.identity(HISTORY.owner).unwrap(),
        Some(State::Active { seq: u64::MAX, .. })
    ));
    log.submit(&HISTORY.entries[8]).unwrap();
    frontier
        .append(tlog::leaf_hash(&HISTORY.entries[8]))
        .unwrap();
    assert_eq!(open_log(root).frontier().unwrap(), frontier);
    assert!(matches!(
        log.submit(&HISTORY.entries[1]),
        Err(Error::Log(log::Error::Log(tlog::Error::TreeFull)))
    ));
    assert!(log.identity(HISTORY.peer).unwrap().is_none());
    assert_eq!(log.identity(HISTORY.owner).unwrap(), Some(State::Revoked));
}

#[test]
fn complete_tile_and_immediate_publication() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("log");
    let disabled = WitnessPolicy::new([], 0, 0).unwrap();
    let mut log = LogStore::create(&path, &DATA.log, disabled.clone()).unwrap();
    let key = SigningKey87::from_seed(&VECTORS.bytes("log_seed")).unwrap();
    let sign = |m: &[u8], ctx: &[u8]| key.sign(m, ctx).ok();
    assert!(log.begin(sign).unwrap());
    let mut events = Vec::new();
    let mut hashes = Vec::new();
    let mut head = Frontier::default();
    for i in 0..=256u64 {
        let mut seed = [0; 32];
        seed[..8].copy_from_slice(&i.to_be_bytes());
        let actor = SigningKey87::from_seed(&seed).unwrap();
        let request = actual_trash_keys::SigningRequest::revoke(actor.verifying_key());
        let sig = actor.sign(request.message(), request.context()).unwrap();
        let raw = request.finish(&sig).unwrap();
        log.submit(&raw).unwrap();
        if i == 256 {
            assert_eq!(&log.get("/tile/entries/1.p/1").unwrap()[4..], raw);
            break;
        }
        let leaf = tlog::leaf_hash(&raw);
        head.append(leaf).unwrap();
        hashes.extend_from_slice(&leaf);
        events.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        events.extend_from_slice(&raw);
        if i == 254 {
            assert!(matches!(
                log.get("/tile/0/0"),
                Err(Error::Log(log::Error::NotFound))
            ));
            assert_eq!(log.get("/tile/entries/0.p/255").unwrap(), events);
        }
    }
    drop(log);
    let mut log = LogStore::open(&path, &DATA.log, disabled.clone()).unwrap();
    assert_eq!(log.get("/tile/entries/0").unwrap(), events);
    assert_eq!(log.get("/tile/0/0").unwrap(), hashes);
    assert_eq!(log.get("/tile/0/0.p/255").unwrap(), &hashes[..255 * 64]);
    assert_eq!(log.get("/tile/entries/0.p/1").unwrap(), &events[..7224]);
    assert_eq!(log.get("/tile/1/0.p/1").unwrap(), head.root());
    assert!(log.begin(sign).unwrap());
    let cp = LogStore::open(&path, &DATA.log, disabled)
        .unwrap()
        .get("/checkpoint")
        .unwrap();
    assert_eq!(DATA.verify(&cp, 0, 0).unwrap().tree_size(), 257);
}

#[test]
fn recover_committed_log_after_process_exit_with_an_open_transaction() {
    const TEST_DIR: &str = "ACTUAL_TRASH_TEST_LOG_DIR";
    if let Some(root) = std::env::var_os(TEST_DIR) {
        let root = Path::new(&root);
        let mut log = open_log(root);
        log.submit(&HISTORY.entries[0]).unwrap();
        log.submit(&HISTORY.entries[1]).unwrap();
        let cp = LOG.bytes_vec("checkpoint_2");
        log.begin(|_, _| Some(log_signature(&cp))).unwrap();
        log.accept(witness(2), &cp[4829..9456]).unwrap();
        // Leave dirty pages behind in a subsequent, uncommitted transaction.
        let writer = Connection::open(root.join("log")).unwrap();
        writer
            .execute_batch(
                "PRAGMA cache_size = 1;
            BEGIN IMMEDIATE;
            DELETE FROM identities;
            DELETE FROM tiles;
            UPDATE head SET pending = NULL;",
            )
            .unwrap();
        std::process::exit(74);
    }
    let dir = tempdir().unwrap();
    let root = dir.path();
    LogStore::create(root.join("log"), &DATA.log, policy()).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "recover_committed_log_after_process_exit_with_an_open_transaction",
        ])
        .env(TEST_DIR, root)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(74));
    let mut log = open_log(root);
    digest(
        log.publisher().unwrap().snapshot().pending.unwrap(),
        "partial_2",
    );
    assert_eq!(log.frontier().unwrap().size(), 2);
    assert_eq!(
        log.get("/tile/0/0.p/2").unwrap(),
        &LOG.bytes_vec("hashes")[..128]
    );
    assert_eq!(
        &log.get("/tile/entries/0.p/1").unwrap()[4..],
        HISTORY.entries[0]
    );
    for id in [HISTORY.owner, HISTORY.peer] {
        assert!(matches!(
            log.identity(id).unwrap(),
            Some(State::Active { seq: 0, .. })
        ));
    }
    let cp = LOG.bytes_vec("checkpoint_2");
    assert!(
        log.accept(witness(0), cp.last_chunk::<4627>().unwrap())
            .unwrap()
    );
    assert_eq!(log.get("/checkpoint").unwrap(), cp);
}
