#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[path = "support/slots.rs"]
mod slots;

use actual_trash_keys::{
    State,
    checkpoint::{self, Signature, WitnessPolicy},
    client::{Client, Freshness},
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
use std::{assert_matches, fs, path::Path, process::Command, sync::Barrier, thread};
use tempfile::tempdir;
use verified_garbage::{hashes::sha512::Sha512, mldsa87::SigningKey87};

const LOG: Vector = Vector(include_str!("../../vectors/log-server.txt"));
const RECOVERY: Vector = Vector(include_str!("../../vectors/storage-recovery.txt"));

fn open_log(root: &Path) -> LogStore<'static> {
    LogStore::open(root.join("log"), &DATA.log, policy()).unwrap()
}

fn open_witness(root: &Path, i: usize) -> WitnessStore {
    WitnessStore::open(
        root.join(format!("w{i}")),
        root.join(format!("record{i}")),
        &DATA.log,
        &DATA.keys[i],
    )
    .unwrap()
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
    let mut ingest = client.begin(&cp, || Some(100)).unwrap();
    let tile = ingest.next_tile().unwrap();
    assert_eq!((tile.index(), tile.width()), (0, n));
    let bytes = log.get(&format!("/tile/entries/0.p/{n}")).unwrap();
    for chunk in bytes.chunks(127) {
        ingest.feed(chunk).unwrap();
    }
    let report = ingest
        .finish_tile()
        .unwrap()
        .commit(|| Some(100), |_| true)
        .unwrap();
    assert!(report.invalid_entries.is_empty());
    assert_eq!(client.snapshot().freshness, Some(Freshness::Verified));
    assert_eq!(client.snapshot().checkpoint.as_ref(), Some(&cp));
}

// Exit inside the signer without running destructors. The parent must
// reacquire both files and recover the committed advance.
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
        let server = open_witness(root, i);
        let log = open_log(root);
        let mut wire = log.request(witness(i), None).unwrap();
        if n == "5" {
            assert!(matches!(
                server.cosign(&wire, || Some(100), |_, _| panic!()),
                Err(Error::Witness(checkpoint::Error::Stale(2)))
            ));
            wire = log
                .request(witness(i), Some(&LOG.bytes_vec("stale_2")))
                .unwrap();
            assert_eq!(wire, LOG.bytes_vec("cosign_2_5"));
        }
        server
            .cosign(
                &wire,
                || Some(100),
                |message, _| {
                    assert_eq!(&message[8..], RECOVERY.bytes_vec(&format!("body_{n}")));
                    std::process::exit(73)
                },
            )
            .unwrap();
        panic!("unexpected cached signature");
    }
    let dir = tempdir().unwrap();
    let root = dir.path();
    LogStore::create(root.join("log"), &DATA.log, policy()).unwrap();
    for i in [0, 2] {
        WitnessStore::create(
            root.join(format!("w{i}")),
            root.join(format!("record{i}")),
            &DATA.log,
            &DATA.keys[i],
        )
        .unwrap();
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
            let store = open_witness(root, i);
            let (body, signed_response) = store.state().unwrap();
            assert_eq!(
                body.as_bytes().as_slice(),
                RECOVERY.bytes_vec(&format!("body_{n}"))
            );
            if n == 2 {
                assert!(signed_response.is_none());
            } else {
                digest(&signed_response.unwrap(), &format!("signed_w{i}_2"));
            }
            drop(store);
            let retry = open_log(root)
                .request(witness(i), Some(&(n as u64).to_be_bytes()))
                .unwrap();
            digest(&retry, &format!("retry_{n}"));
            let start = 4765 + slot * 4699 + 64;
            let sig = open_witness(root, i)
                .cosign(
                    &retry,
                    || Some(100),
                    |msg, ctx| {
                        assert_eq!(&msg[..8], &100u64.to_be_bytes());
                        assert_eq!(&msg[8..], &cp[..136]);
                        assert_eq!(ctx, b"actual-trash-v1 sig:log:witness");
                        Some(cp[start + 8..start + 4635].try_into().unwrap())
                    },
                )
                .unwrap();
            let response = open_witness(root, i).last_signed().unwrap().unwrap();
            digest(&response, &format!("signed_w{i}_{n}"));
            // Lose the POST response after commit, then recover it without invoking the signer.
            let cached = open_witness(root, i)
                .cosign(&retry, || Some(100), |_, _| panic!("signed twice"))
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
        let mut writer = log.clone();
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
    let mut other = log.clone();
    let result = log.begin(|_, _| {
        // A second publisher wins while the first signer is busy.
        other.begin(|_, _| Some(log_signature(&cp))).unwrap();
        other.accept(witness(2), &cp[4829..9464]).unwrap();
        other.submit(&HISTORY.entries[5]).unwrap();
        Some(log_signature(&cp))
    });
    assert_matches!(result, Err(Error::Stale));
    let publisher = log.publisher().unwrap();
    digest(publisher.snapshot().pending.unwrap(), "partial_2");
    assert_eq!(log.frontier().unwrap().size(), 3);
    assert!(
        log.accept(witness(0), cp.last_chunk::<4635>().unwrap())
            .unwrap()
    );
    drop(other);
    drop(log);
    assert_eq!(open_log(root).get("/checkpoint").unwrap(), cp);
}

#[test]
fn admission_during_signing_preserves_the_frozen_prefix() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("log");
    let mut log = LogStore::create(&path, &DATA.log, policy()).unwrap();
    log.submit(&HISTORY.entries[0]).unwrap();
    log.submit(&HISTORY.entries[1]).unwrap();
    let cp = LOG.bytes_vec("checkpoint_2");
    let mut writer = log.clone();
    let published = log
        .begin(|msg, _| {
            assert_eq!(msg, &cp[..136]);
            writer.submit(&HISTORY.entries[5]).unwrap();
            Some(log_signature(&cp))
        })
        .unwrap();
    assert!(!published);
    drop(writer);
    drop(log);

    let mut log = open_log(dir.path());
    assert_eq!(log.frontier().unwrap().size(), 3);
    digest(
        log.publisher().unwrap().snapshot().pending.unwrap(),
        "pending_2",
    );
    assert!(!log.accept(witness(2), &cp[4829..9464]).unwrap());
    assert!(
        log.accept(witness(0), cp.last_chunk::<4635>().unwrap())
            .unwrap()
    );
    drop(log);
    assert_eq!(open_log(dir.path()).get("/checkpoint").unwrap(), cp);
}

#[test]
fn concurrent_witnesses_return_one_committed_signature() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let path = root.join("w0");
    let record = root.join("record");
    let writer = WitnessStore::create(&path, &record, &DATA.log, &DATA.keys[0]).unwrap();
    assert!(WitnessStore::open(&path, &record, &DATA.log, &DATA.keys[0]).is_err());
    let barrier = Barrier::new(2);
    let request = || {
        let mut called = false;
        barrier.wait();
        let sig = writer
            .cosign(
                DATA.request(0, 0),
                || Some(100),
                |_, _| {
                    called = true;
                    assert!(writer.last_signed().unwrap().is_none());
                    Some(DATA.replies[0][8..].try_into().unwrap())
                },
            )
            .unwrap();
        assert_eq!(sig.as_slice(), DATA.replies[0]);
        called
    };
    thread::scope(|scope| {
        let other = scope.spawn(request);
        assert_ne!(request(), other.join().unwrap());
    });
    let previous = writer.last_signed().unwrap().unwrap();
    writer
        .cosign(
            DATA.request(0, 1),
            || Some(100),
            |_, _| {
                let reader = &writer;
                assert_eq!(reader.state().unwrap().0, DATA.bodies[1]);
                assert_eq!(reader.last_signed().unwrap().unwrap(), previous);
                Some(DATA.replies[1][8..].try_into().unwrap())
            },
        )
        .unwrap();
    assert_ne!(writer.last_signed().unwrap().unwrap(), previous);
}

#[test]
fn ownership_and_incomplete_final_append() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("log");
    let mut log = LogStore::create(&path, &DATA.log, policy()).unwrap();
    assert!(LogStore::open(&path, &DATA.log, policy()).is_err());
    log.submit(&HISTORY.entries[0]).unwrap();
    let prefix = std::fs::read(&path).unwrap();
    log.submit(&HISTORY.entries[1]).unwrap();
    drop(log);
    let full = std::fs::read(&path).unwrap();
    for end in [
        prefix.len() + 1,
        prefix.len() + 11,
        full.len() - 1,
        full.len(),
    ] {
        let mut broken = full[..end].to_vec();
        *broken.last_mut().unwrap() ^= 128;
        std::fs::write(&path, broken).unwrap();
        let mut log = open_log(dir.path());
        assert_eq!(std::fs::read(&path).unwrap(), prefix);
        assert_eq!(log.frontier().unwrap().size(), 1);
        assert!(log.identity(HISTORY.peer).unwrap().is_none());
        log.submit(&HISTORY.entries[1]).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), full);
    }
}

#[test]
fn witness_refuses_changed_state_before_or_during_signing() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let path = root.join("w0");
    let record = root.join("record");
    let store = WitnessStore::create(&path, &record, &DATA.log, &DATA.keys[0]).unwrap();
    let genesis = fs::read(&path).unwrap();
    let result = store.cosign(
        DATA.request(0, 1),
        || Some(100),
        |_, _| {
            // Replace a valid advance with a different, formerly valid snapshot.
            fs::write(&path, &genesis).unwrap();
            Some(DATA.replies[1][8..].try_into().unwrap())
        },
    );
    assert_matches!(result, Err(Error::Stale));
    assert_matches!(store.last_signed(), Err(Error::WitnessStopped));
    drop(store);
    assert!(matches!(
        WitnessStore::open(&path, &record, &DATA.log, &DATA.keys[0]),
        Err(Error::Rollback)
    ));

    let other = root.join("other");
    let store =
        WitnessStore::create(&other, root.join("other-record"), &DATA.log, &DATA.keys[1]).unwrap();
    fs::write(&other, genesis).unwrap();
    assert_matches!(
        store.cosign(
            DATA.request(0, 1),
            || Some(100),
            |_, _| panic!("premature signature")
        ),
        Err(Error::Stale)
    );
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
        WitnessStore::create(&path, dir.path().join("record"), &DATA.log, &DATA.log),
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
    assert!(
        WitnessStore::open(&path, dir.path().join("record"), &DATA.log, &DATA.keys[0]).is_err()
    );
    let mut header = std::fs::read(&path).unwrap();
    header[4] += 1;
    std::fs::write(&path, header).unwrap();
    assert!(matches!(
        LogStore::open(&path, &DATA.log, policy()),
        Err(Error::Schema)
    ));

    let path = dir.path().join("w0");
    WitnessStore::create(&path, dir.path().join("record"), &DATA.log, &DATA.keys[0]).unwrap();
    assert!(matches!(
        WitnessStore::open(&path, dir.path().join("record"), &DATA.log, &DATA.keys[1]),
        Err(Error::Configuration)
    ));
    assert!(matches!(
        WitnessStore::open(
            &path,
            dir.path().join("record"),
            &DATA.keys[1],
            &DATA.keys[0]
        ),
        Err(Error::Configuration)
    ));
    let mut bytes = fs::read(&path).unwrap();
    bytes[4] += 1;
    slots::rechecksum_first(&mut bytes);
    fs::write(&path, bytes).unwrap();
    assert!(matches!(
        WitnessStore::open(&path, dir.path().join("record"), &DATA.log, &DATA.keys[0]),
        Err(Error::Schema)
    ));
    let bytes = std::fs::read(&path).unwrap();
    assert!(matches!(
        LogStore::open(&path, &DATA.log, policy()),
        Err(Error::Schema)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let path = dir.path().join("truncated");
    std::fs::File::create_new(&path).unwrap();
    assert!(
        WitnessStore::open(&path, dir.path().join("record"), &DATA.log, &DATA.keys[0]).is_err()
    );
    assert!(
        WitnessStore::create(&path, dir.path().join("record"), &DATA.log, &DATA.keys[0]).is_err()
    );
}

#[test]
fn inconsistent_records_fail_closed() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("log");
    let mut log = LogStore::create(&path, &DATA.log, policy()).unwrap();
    log.submit(&HISTORY.entries[0]).unwrap();
    log.submit(&HISTORY.entries[1]).unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    let at = bytes
        .windows(64)
        .position(|w| w == &HISTORY.entries[0][..64])
        .unwrap();
    drop(log);
    // Test the framing and body independently. Only the body enters the leaf hash.
    for pos in [at - 1, at] {
        std::fs::write(&path, &bytes).unwrap();
        let log = open_log(dir.path());
        bytes[pos] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        assert_matches!(log.get("/tile/entries/0.p/2"), Err(Error::Corrupt));
        assert_matches!(log.frontier(), Err(Error::JournalStopped));
        drop(log);
        assert!(LogStore::open(&path, &DATA.log, policy()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        bytes[pos] ^= 1;
    }

    let path = dir.path().join("w0");
    let record = dir.path().join("record");
    let writer = WitnessStore::create(&path, &record, &DATA.log, &DATA.keys[0]).unwrap();
    writer
        .cosign(
            DATA.request(0, 1),
            || Some(100),
            |_, _| Some(DATA.replies[1][8..].try_into().unwrap()),
        )
        .unwrap();
    let mut bytes = fs::read(&path).unwrap();
    bytes[1000] ^= 1;
    fs::write(&path, &bytes).unwrap();
    assert_matches!(writer.last_signed(), Err(Error::Stale));
    drop(writer);
    // The intact unsigned slot at the same size must not mask the loss of
    // the response committed in the independent record.
    assert!(matches!(
        WitnessStore::open(&path, &record, &DATA.log, &DATA.keys[0]),
        Err(Error::Rollback)
    ));
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn unsigned_counters_and_tree_exhaustion() {
    // Exercise a full tree without constructing a journal of that size.
    let frontier = Frontier::restore(u64::MAX - 1, &[[7; 64]; 63]).unwrap();
    let old = State::Active {
        seq: u64::MAX,
        ek: None,
        leaf_hash: [3; 64],
    };
    let append = log::Submission::prepare(&HISTORY.entries[8], |_| Some(&old))
        .unwrap()
        .stage(&frontier, Some(&old))
        .unwrap();
    assert_eq!(append.state, State::Revoked);
    let frontier = append.frontier;
    assert_eq!(frontier.size(), u64::MAX);
    assert_matches!(
        log::Submission::prepare(&HISTORY.entries[1], |_| None)
            .unwrap()
            .stage(&frontier, None),
        Err(log::Error::Log(tlog::Error::TreeFull))
    );
    assert_eq!(frontier.size(), u64::MAX);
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
    drop(log);
    let cp = LogStore::open(&path, &DATA.log, disabled)
        .unwrap()
        .get("/checkpoint")
        .unwrap();
    assert_eq!(DATA.verify(&cp, 0, 0).unwrap().tree_size(), 257);
}

#[test]
fn recover_committed_prefix_after_exit_during_append() {
    const TEST_DIR: &str = "ACTUAL_TRASH_TEST_LOG_DIR";
    if let Some(root) = std::env::var_os(TEST_DIR) {
        let root = Path::new(&root);
        let mut log = open_log(root);
        log.submit(&HISTORY.entries[0]).unwrap();
        log.submit(&HISTORY.entries[1]).unwrap();
        let cp = LOG.bytes_vec("checkpoint_2");
        log.begin(|_, _| Some(log_signature(&cp))).unwrap();
        log.accept(witness(2), &cp[4829..9464]).unwrap();
        // Exit without destructors in the middle of a subsequent append.
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(root.join("log"))
            .unwrap();
        file.write_all(&[0x12, 0x53, 3, 0, 0]).unwrap();
        std::process::exit(74);
    }
    let dir = tempdir().unwrap();
    let root = dir.path();
    LogStore::create(root.join("log"), &DATA.log, policy()).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "recover_committed_prefix_after_exit_during_append",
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
        assert_matches!(
            log.identity(id).unwrap(),
            Some(State::Active { seq: 0, .. })
        );
    }
    let cp = LOG.bytes_vec("checkpoint_2");
    assert!(
        log.accept(witness(0), cp.last_chunk::<4635>().unwrap())
            .unwrap()
    );
    assert_eq!(log.get("/checkpoint").unwrap(), cp);
}

#[test]
fn repair_checks_the_prior_record_against_the_carried_response() {
    let dir = tempdir().unwrap();
    let primary = dir.path().join("state");
    let record = dir.path().join("record");
    let writer = WitnessStore::create(&primary, &record, &DATA.log, &DATA.keys[0]).unwrap();
    writer
        .cosign(
            DATA.request(0, 1),
            || Some(100),
            |_, _| Some(DATA.replies[1][8..].try_into().unwrap()),
        )
        .unwrap();
    assert_matches!(
        writer.cosign(DATA.request(1, 2), || Some(100), |_, _| None),
        Err(Error::Signing)
    );
    let mut records = fs::read(&record).unwrap();
    writer
        .cosign(
            DATA.request(2, 2),
            || Some(100),
            |_, _| Some(DATA.replies[2][8..].try_into().unwrap()),
        )
        .unwrap();
    drop(writer);

    // Generation 3 carries the response signed in generation 2. Alter that
    // independent record at the same tree size, keeping its primary digest.
    slots::conflict_first_record(&mut records);
    fs::write(&record, &records).unwrap();
    assert!(matches!(
        WitnessStore::open(&primary, &record, &DATA.log, &DATA.keys[0]),
        Err(Error::Rollback)
    ));
    assert_eq!(fs::read(&record).unwrap(), records);
}

#[test]
fn interrupted_slot_writes_recover_only_the_attested_history() {
    let dir = tempdir().unwrap();
    let primary = dir.path().join("state");
    let record = dir.path().join("record");
    let writer = WitnessStore::create(&primary, &record, &DATA.log, &DATA.keys[0]).unwrap();
    let reopen = || WitnessStore::open(&primary, &record, &DATA.log, &DATA.keys[0]);
    let files = || (fs::read(&primary).unwrap(), fs::read(&record).unwrap());
    let genesis = files();
    let sign = |_: &[u8], _: &[u8]| Some(DATA.replies[1][8..].try_into().unwrap());
    assert_matches!(
        writer.cosign(DATA.request(0, 1), || Some(100), |_, _| None),
        Err(Error::Signing)
    );
    let advanced = files();
    writer
        .cosign(DATA.request(1, 1), || Some(100), sign)
        .unwrap();
    let signed = files();
    drop(writer);

    for (old, next, index) in [(&genesis, &advanced, 1), (&advanced, &signed, 0)] {
        for first in [true, false] {
            let (mut p, mut r) = if first {
                old.clone()
            } else {
                (next.0.clone(), old.1.clone())
            };
            let (file, complete) = if first {
                (&mut p, &next.0)
            } else {
                (&mut r, &next.1)
            };
            let size = file.len() / 2;
            let start = size * index;
            file[start..start + size / 2].copy_from_slice(&complete[start..start + size / 2]);
            fs::write(&primary, &p).unwrap();
            fs::write(&record, &r).unwrap();
            let store = reopen().unwrap();
            let (body, signed_response) = store.state().unwrap();
            let expected = if first { old } else { next };
            assert_eq!(body, DATA.bodies[usize::from(expected != &genesis)]);
            assert_eq!(signed_response.is_some(), expected == &signed);
            if !first {
                assert_eq!(files(), *expected);
            }
        }
    }

    // Only the primary can have an interrupted first write while both
    // files still report genesis.
    let mut premature = genesis.1.clone();
    let second_slot = premature.len() / 2;
    premature[second_slot] = advanced.1[second_slot];
    fs::write(&primary, &genesis.0).unwrap();
    fs::write(&record, premature).unwrap();
    assert!(matches!(reopen(), Err(Error::Rollback)));

    // Independent record two generations behind, or both newest slots
    // damaged: neither can result from one interrupted write.
    fs::write(&primary, &signed.0).unwrap();
    fs::write(&record, &genesis.1).unwrap();
    assert!(matches!(reopen(), Err(Error::Rollback)));
    let (mut p, mut r) = signed;
    p[5] ^= 1;
    r[5] ^= 1;
    fs::write(&primary, p).unwrap();
    fs::write(&record, r).unwrap();
    assert!(matches!(reopen(), Err(Error::Rollback)));
}

#[test]
fn concurrent_advance_and_renewal_serialize_at_the_current_body() {
    let dir = tempdir().unwrap();
    let store = WitnessStore::create(
        dir.path().join("primary"),
        dir.path().join("record"),
        &DATA.log,
        &DATA.keys[0],
    )
    .unwrap();
    let key = SigningKey87::from_seed(&VECTORS.bytes("w0_seed")).unwrap();
    let sign = |m: &[u8], c: &[u8]| key.sign(m, c).ok();
    store
        .cosign(DATA.request(0, 0), || Some(100), sign)
        .unwrap();
    let barrier = Barrier::new(2);
    thread::scope(|scope| {
        let renew = scope.spawn(|| {
            barrier.wait();
            store.cosign(DATA.request(0, 0), || Some(160), sign)
        });
        barrier.wait();
        let advanced = store
            .cosign(DATA.request(0, 1), || Some(160), sign)
            .unwrap();
        match renew.join().unwrap() {
            Ok(reply) => checkpoint::CosignResponse::parse(&reply)
                .unwrap()
                .verify(&DATA.keys[0], &DATA.bodies[0])
                .unwrap(),
            Err(Error::Witness(checkpoint::Error::Rollback)) => (),
            other => panic!("unexpected renewal {other:?}"),
        }
        assert_eq!(store.state().unwrap().0, DATA.bodies[1]);
        assert_eq!(
            store
                .cosign(DATA.request(1, 1), || Some(160), |_, _| panic!())
                .unwrap(),
            advanced
        );
    });
}
