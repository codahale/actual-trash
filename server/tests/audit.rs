//! Offline verification of admissions, published snapshots and reservations.
#![forbid(unsafe_code)]

#[path = "support/audit.rs"]
mod audit;
#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;

use actual_trash_keys::{
    Identity,
    certificate::{Body, Error as Verification, Signature},
    tlog::Hash,
};
use actual_trash_server::{
    Error,
    storage::log::{Config, Log, Report},
};
use audit::{admit, advance, certificate, config, reply};
use key_events::{KEYS, certificates, vector::Vector};
use redb::{Database, ReadableTable, TableDefinition};
use std::{fs, path::Path, process::Command};

const REDUCTION: Vector = Vector(include_str!("../../vectors/reduction.txt"));

fn cli(root: &Path, n: usize) {
    let result = Command::new(env!("CARGO_BIN_EXE_actual-trash-log"))
        .current_dir(root)
        .args([
            "--db",
            "log.db",
            "--independent",
            "record",
            "--signing-vk",
            "log.vk",
            "--threshold",
            "3",
            "--faults",
            "1",
            "--witness",
            "w3",
            "--witness",
            "w1",
            "--witness",
            "w0",
            "--witness",
            "w2",
            "audit",
            "--checkpoint",
            "retained",
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        String::from_utf8(result.stdout).unwrap(),
        format!("admitted={n} published={n} pending=none\n")
    );
}

#[test]
fn public_only_cli_and_independent_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let c = config(root);
    fs::write(root.join("log.vk"), c.log.as_bytes()).unwrap();
    for (i, key) in c.witnesses.iter().enumerate() {
        fs::write(root.join(format!("w{i}")), key.as_bytes()).unwrap();
    }
    c.initialize().unwrap();
    let history = certificates::history();
    let id = Identity::from_bytes(KEYS.bytes("id"));
    fs::write(root.join("retained"), certificates::DATA.bytes_vec("all_0")).unwrap();
    // The sixth fixture event repeats the first byte for byte. Admission
    // assigns it the original index even though replay would apply it now.
    for n in 0..=5 {
        let log = Log::open(c.clone()).unwrap();
        if n > 0 {
            assert_eq!(admit(&log, &history[n - 1]), (n - 1) as u64);
        }
        advance(&log, n, 3);
        let snapshot = log.snapshot().unwrap().unwrap();
        assert_eq!(snapshot.body(), &certificates::expected(n));
        assert_eq!(&snapshot.frontier().root(), snapshot.body().log_root());
        if n > 0 {
            let mut leaf = Vec::new();
            snapshot.leaf(id).unwrap().encode_prior(&mut leaf);
            assert_eq!(leaf, REDUCTION.bytes_vec(&format!("competing_{}", n - 1)));
            assert_eq!(
                snapshot.interval(0, n as u64).unwrap(),
                history[..n].concat()
            );
        }
        if n == 5 {
            assert_eq!(admit(&log, &history[5]), 0);
            assert!(log.prepare(&audit::LOG, false).unwrap().is_none());
        }
        assert!(c.audit(None).is_err());
        drop((snapshot, log));
        cli(root, n);
        // Different witness subset, different signature and expired times.
        fs::write(
            root.join("retained"),
            certificate(&certificates::expected(n)),
        )
        .unwrap();
    }
}

#[test]
fn archive_requires_an_exact_replayed_prefix_and_the_latest_independent_record() {
    let dir = tempfile::tempdir().unwrap();
    let c = config(dir.path());
    assert!(c.audit(None).is_err());
    assert!(!c.db.exists() && !c.independent.exists());
    c.initialize().unwrap();
    let genesis = certificates::DATA.bytes_vec("quorum_0");
    assert!(c.audit(Some(&genesis)).is_err());
    let old = fs::read(&c.db).unwrap();
    let log = Log::open(c.clone()).unwrap();
    advance(&log, 0, 3);
    for event in &certificates::history()[..5] {
        admit(&log, event);
    }
    advance(&log, 5, 3);
    drop(log);
    let expected = Report {
        admitted: 5,
        published: Some(5),
        pending: None,
    };
    assert_eq!(c.audit(Some(&genesis)).unwrap(), expected);
    for n in 1..=5 {
        let body = certificates::expected(n);
        assert_eq!(c.audit(Some(&certificate(&body))).unwrap(), expected);
        // A valid quorum over a different admitted sequence must fail even
        // at a size that was never a publication boundary.
        let mut encoded = body.encode();
        encoded[72] ^= 1;
        let fork = certificate(&Body::parse(&encoded).unwrap());
        assert!(c.audit(Some(&fork)).is_err());
    }
    let future = certificates::DATA.bytes_vec("all_12");
    assert!(c.audit(Some(&future)).is_err());
    let mut wrong = c.clone();
    wrong.threshold = 4;
    assert!(matches!(wrong.audit(None), Err(Error::Configuration)));
    wrong.threshold = 0;
    assert!(wrong.audit(None).is_err());
    let record = fs::read(&c.independent).unwrap();
    fs::write(&c.db, old).unwrap();
    assert!(matches!(c.audit(None), Err(Error::Rollback)));
    assert!(matches!(Log::open(c.clone()), Err(Error::Rollback)));
    assert_eq!(fs::read(c.independent).unwrap(), record);
}

fn pending(c: &Config) {
    c.initialize().unwrap();
    let log = Log::open(c.clone()).unwrap();
    let raw = certificates::history();
    advance(&log, 0, 3);
    admit(&log, &raw[0]);
    admit(&log, &raw[1]);
    advance(&log, 2, 1);
    admit(&log, &raw[2]);
}

#[test]
fn audit_preserves_source_after_clean_and_interrupted_shutdown() {
    const CHILD: &str = "AT_AUDIT_INTERRUPTED";
    if let Some(root) = std::env::var_os(CHILD) {
        let c = config(Path::new(&root));
        c.initialize().unwrap();
        let log = Log::open(c).unwrap();
        advance(&log, 0, 3);
        admit(&log, &certificates::history()[0]);
        std::process::exit(0);
    }

    for interrupted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let c = config(dir.path());
        if interrupted {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "audit_preserves_source_after_clean_and_interrupted_shutdown",
                ])
                .env(CHILD, dir.path())
                .status()
                .unwrap();
            assert!(status.success());
            assert!(matches!(
                Database::builder().open_read_only(&c.db),
                Err(redb::DatabaseError::RepairAborted)
            ));
        } else {
            pending(&c);
        }
        let db = fs::read(&c.db).unwrap();
        let independent = fs::read(&c.independent).unwrap();
        let unchanged = || {
            assert!(fs::read(&c.db).unwrap() == db);
            assert!(fs::read(&c.independent).unwrap() == independent);
        };
        let mut wrong = c.clone();
        wrong.threshold = 4;
        assert!(matches!(wrong.audit(None), Err(Error::Configuration)));
        unchanged();
        assert_eq!(
            c.audit(None).unwrap().admitted,
            if interrupted { 1 } else { 3 }
        );
        unchanged();
    }
}

// Mutate logical values through redb so the engine's page checksums remain
// valid. A failed offline audit must leave both the record and evidence intact.
fn edit(c: &Config, f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    const STATE: TableDefinition<u8, &[u8]> = TableDefinition::new("log_state");
    let db = Database::open(&c.db).unwrap();
    let tx = db.begin_write().unwrap();
    let mut table = tx.open_table(STATE).unwrap();
    let mut record = table.get(0).unwrap().unwrap().value().to_vec();
    f(&mut record);
    if table.get(0).unwrap().unwrap().value() == record {
        return record;
    }
    table.insert(0, record.as_slice()).unwrap();
    drop(table);
    tx.commit().unwrap();
    record
}

#[test]
fn audit_checks_the_pending_signature_replies_and_reserved_range() {
    let dir = tempfile::tempdir().unwrap();
    let c = config(dir.path());
    pending(&c);
    assert_eq!(
        c.audit(None).unwrap(),
        Report {
            admitted: 3,
            published: Some(0),
            pending: Some(2)
        }
    );
    let independent = fs::read(&c.independent).unwrap();
    let original = edit(&c, |_| {});
    let body = 8 + 2 * size_of::<Hash>();
    let signature = body + certificates::expected(2).encoded_len();
    let response = signature + size_of::<Signature>() + Identity::SIZE;
    for (at, error) in [
        (signature, Verification::InvalidLogSignature),
        (response + 8, Verification::InvalidWitnessSignature),
    ] {
        let bad = edit(&c, |bytes| {
            bytes.clone_from(&original);
            bytes[at] ^= 1;
        });
        assert!(matches!(c.audit(None), Err(Error::Verification(e)) if e == error));
        assert!(Log::open(c.clone()).is_err());
        assert_eq!(edit(&c, |_| {}), bad);
    }
    // A syntactically valid, unsigned reservation at this size must be
    // reconstructed from the exact admitted bytes before it can be signed.
    edit(&c, |bytes| {
        *bytes = original[..signature].to_vec();
        bytes[body + 72] ^= 1;
    });
    assert!(matches!(c.audit(None), Err(Error::Corrupt)));
    edit(&c, |bytes| *bytes = original[..body].to_vec());
    assert!(matches!(c.audit(None), Err(Error::Rollback)));
    edit(&c, |bytes| {
        bytes.clone_from(&original);
        bytes[8] ^= 1;
    });
    assert!(matches!(c.audit(None), Err(Error::Audit(_))));
    assert_eq!(fs::read(c.independent).unwrap(), independent);
}

#[test]
fn audit_checks_the_unpublished_suffix_and_deduplication_index() {
    const EVENTS: TableDefinition<u64, (&Hash, &[u8])> = TableDefinition::new("events");
    const HASHES: TableDefinition<(&Hash, u64), ()> = TableDefinition::new("event_hashes");
    let dir = tempfile::tempdir().unwrap();
    let c = config(dir.path());
    pending(&c);
    let original = fs::read(&c.db).unwrap();
    for change in 0..4 {
        fs::write(&c.db, &original).unwrap();
        let db = Database::open(&c.db).unwrap();
        let tx = db.begin_write().unwrap();
        {
            let mut table = tx.open_table(EVENTS).unwrap();
            let (hash, bytes) = table
                .get(if change == 0 { 0 } else { 2 })
                .unwrap()
                .map(|row| {
                    let (h, bytes) = row.value();
                    (*h, bytes.to_vec())
                })
                .unwrap();
            match change {
                0 => {
                    table.insert(2, (&hash, bytes.as_slice())).unwrap();
                }
                1 => {
                    table.insert(2, (&hash, &bytes[..bytes.len() - 1])).unwrap();
                }
                2 => {
                    table.remove(2).unwrap();
                }
                _ => {
                    let mut hashes = tx.open_table(HASHES).unwrap();
                    hashes.remove((&hash, 2)).unwrap().unwrap();
                    hashes.insert((&[0; 64], 2), ()).unwrap();
                }
            }
        }
        tx.commit().unwrap();
        drop(db);
        let Err(Error::Audit(message)) = c.audit(None) else {
            panic!("missed suffix damage {change}");
        };
        if change == 3 {
            assert!(message.contains("deduplication"));
        }
        assert!(Log::open(c.clone()).is_err());
    }
}

#[test]
fn renewal_persists_while_an_advance_is_pending() {
    let dir = tempfile::tempdir().unwrap();
    let c = config(dir.path());
    pending(&c);
    let log = Log::open(c.clone()).unwrap();
    let snapshot = log.snapshot().unwrap().unwrap();
    let body = snapshot.body();
    let before = certificates::pins().verify(snapshot.certificate()).unwrap();
    let (id, fresh) = reply(body, 0, 600);
    let (_, older) = reply(body, 0, 500);
    assert!(
        !log.collect(body, Identity::from(&c.witnesses[1]), &fresh)
            .unwrap()
    );
    for bytes in [&fresh, &fresh, &older] {
        assert!(log.collect(body, id, bytes).unwrap());
    }
    let (late, bytes) = reply(body, 3, 601);
    assert!(log.collect(body, late, &bytes).unwrap());
    let latest = log.snapshot().unwrap().unwrap();
    let after = certificates::pins().verify(latest.certificate()).unwrap();
    assert_eq!(before.signature(), after.signature());
    assert_eq!(before.replies()[&id].timestamp(), 1);
    assert_eq!(after.replies()[&id].timestamp(), 600);
    assert_eq!(after.replies()[&late].timestamp(), 601);
    let retained = after.as_bytes().to_vec();
    drop((snapshot, latest, log));
    assert_eq!(c.audit(Some(&retained)).unwrap().pending, Some(2));
    let log = Log::open(c.clone()).unwrap();
    assert_eq!(log.snapshot().unwrap().unwrap().certificate(), retained);
    advance(&log, 2, 3);
    drop(log);
    assert_eq!(c.audit(Some(&retained)).unwrap().published, Some(2));
}

#[test]
fn replay_and_snapshot_reference_cases() {
    for i in 0..5 {
        audit::check_snapshot([i, 2, 0, 0, 0, 0]);
        audit::check_snapshot([i, 2, 1, 0, 0, 0]);
    }
    for fault in 4..12 {
        audit::check_snapshot([3, 1, 4, fault, 2, 1]);
    }
    for ops in [
        &[4, 1, 7, 10, 9][..],
        &[14, 15, 14, 0x19],
        &[1, 12, 11, 13],
        &[],
    ] {
        audit::check_replay(ops);
    }
}
