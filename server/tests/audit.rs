//! Offline operator checks, including history that ordinary startup trusts.
#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;

use actual_trash_keys::{
    SigningRequest,
    checkpoint::{WitnessPolicy, WitnessedCheckpoint},
    log::audit::Report,
};
use actual_trash_server::{Error, LogStore, audit_log};
use key_events::{
    checkpoints::DATA,
    client::{HISTORY, witness},
    server::policy,
    vector::{Vector, mldsa_sign_with_rnd},
};
use rusqlite::Connection;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use verified_garbage::mldsa87::SigningKey87;

const LOG: Vector = Vector(include_str!("../../vectors/log-server.txt"));
const AUDIT: Vector = Vector(include_str!("../../vectors/audit.txt"));
const ORDER: [usize; 5] = [0, 1, 5, 8, 7];

fn create(path: &Path, n: usize) -> LogStore<'static> {
    let mut db = LogStore::create(path, &DATA.log, policy()).unwrap();
    for &i in &ORDER[..n] {
        db.submit(&HISTORY.entries[i]).unwrap();
    }
    db
}

fn audit(path: &Path, retained: Option<&[u8]>) -> Result<Report, Error> {
    audit_log(path, &DATA.log, policy(), retained)
}

fn fails(path: &Path, retained: Option<&[u8]>, location: &str) {
    let error = audit(path, retained).unwrap_err().to_string();
    assert!(error.contains(location), "expected {location:?} in {error}");
}

fn run(root: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_actual-trash-log"))
        .current_dir(root)
        .args([
            "--db",
            "log.db",
            "--signing-vk",
            "log.vk",
            "--threshold",
            "2",
            "--witness",
            "w1.vk",
            "--witness",
            "w0.vk",
            "--witness",
            "w2.vk",
        ])
        .args(extra)
        .output()
        .unwrap()
}

fn check_report(root: &Path, args: &[&str], field: &str) {
    let result = run(root, args);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.stderr.is_empty());
    assert_eq!(result.stdout, AUDIT.bytes_vec(field));
}

#[test]
fn public_only_cli_sees_committed_wal_and_matches_every_reference_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = root.join("log.db");
    fs::write(root.join("log.vk"), DATA.log.as_bytes()).unwrap();
    for (i, key) in DATA.keys.iter().enumerate() {
        fs::write(root.join(format!("w{i}.vk")), key.as_bytes()).unwrap();
    }
    let mut db = create(&path, 0);
    check_report(root, &["audit"], "report_0");
    let cp2 = LOG.bytes_vec("checkpoint_2");
    let cp5 = LOG.bytes_vec("checkpoint_5");
    for (n, event) in (1..).zip(ORDER) {
        db.submit(&HISTORY.entries[event]).unwrap();
        if n == 2 || n == 5 {
            let cp = if n == 2 { &cp2 } else { &cp5 };
            db.begin(|_, _| Some(cp[136..4763].try_into().unwrap()))
                .unwrap();
            db.accept(witness(2), &cp[4829..9456]).unwrap();
            if n == 2 {
                assert!(
                    db.accept(witness(0), cp.last_chunk::<4627>().unwrap())
                        .unwrap()
                );
                fs::write(root.join("retained"), db.get("/checkpoint").unwrap()).unwrap();
            }
        }
        assert_eq!(
            db.frontier().unwrap().roots().as_flattened(),
            AUDIT.bytes_vec(&format!("frontier_{n}"))
        );
        check_report(root, &["audit"], &format!("report_{n}"));
    }
    assert!(
        db.accept(witness(0), cp5.last_chunk::<4627>().unwrap())
            .unwrap()
    );
    let args = ["audit", "--checkpoint", "retained"];
    check_report(root, &args, "complete");
    fs::write(
        root.join("retained"),
        vec![0; WitnessedCheckpoint::MAX_SIZE + 1],
    )
    .unwrap();
    for (args, diagnostic) in [
        (
            &["--signing-seed", "unused", "audit"][..],
            "does not accept",
        ),
        (&args[..], "retained checkpoint"),
    ] {
        let out = run(root, args);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains(diagnostic));
    }
}

#[test]
fn older_backup_and_publication_rollback_require_independent_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let cp2 = LOG.bytes_vec("checkpoint_2");
    let cp5 = LOG.bytes_vec("checkpoint_5");
    let mut db = create(&path, 2);
    let sql = Connection::open(&path).unwrap();
    fails(&path, Some(&cp2), "missing published");
    sql.execute("UPDATE head SET published=?", [&cp2]).unwrap();
    assert_eq!(audit(&path, None).unwrap().size, 2);
    fails(&path, Some(&cp5), "rollback");
    for &i in &ORDER[2..] {
        db.submit(&HISTORY.entries[i]).unwrap();
    }
    assert_eq!(audit(&path, Some(&cp2)).unwrap().size, 5);
    fails(&path, Some(&cp5), "rollback");
    sql.execute("UPDATE head SET published=?", [&cp5]).unwrap();
    // A different witness subset signed the same body at size two.
    assert_eq!(
        audit(&path, Some(&HISTORY.checkpoints[2]))
            .unwrap()
            .retained,
        Some(2)
    );
    fails(
        &path,
        Some(&HISTORY.fork),
        "retained checkpoint root mismatch at size 5",
    );
    fails(
        &path,
        Some(&HISTORY.checkpoints[3]),
        "retained checkpoint root mismatch at size 3",
    );
    let mut damaged = cp2.clone();
    *damaged.last_mut().unwrap() ^= 1;
    fails(&path, Some(&damaged), "retained checkpoint");
    fails(
        &path,
        Some(&[&cp2[..4763], &[0, 0]].concat()),
        "retained checkpoint",
    );
}

#[test]
fn checks_log_and_witness_signatures_and_pending_prefix_before_the_head() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let _db = create(&path, 4);
    let sql = Connection::open(&path).unwrap();
    let cp = LOG.bytes_vec("checkpoint_2");
    let mut partial = [&cp[..4763], &[0, 1], &cp[4765..9456]].concat();
    sql.execute("UPDATE head SET pending=?", [&partial])
        .unwrap();
    assert_eq!(audit(&path, None).unwrap().pending, Some(2));
    *partial.last_mut().unwrap() ^= 1;
    sql.execute("UPDATE head SET pending=?", [&partial])
        .unwrap();
    fails(&path, None, "pending");
    let wrong = &HISTORY.checkpoints[3];
    sql.execute(
        "UPDATE head SET pending=?",
        [[&wrong[..4763], &[0, 0]].concat()],
    )
    .unwrap();
    fails(&path, None, "pending checkpoint root mismatch at size 3");
    sql.execute("UPDATE head SET pending=?", [&cp]).unwrap();
    fails(&path, None, "pending");
    sql.execute("UPDATE head SET pending=NULL, published=?", [wrong])
        .unwrap();
    fails(&path, None, "published checkpoint root mismatch at size 3");
    sql.execute(
        "UPDATE head SET published=?",
        [LOG.bytes_vec("checkpoint_5")],
    )
    .unwrap();
    fails(&path, None, "exceeds head 4");
    let mut damaged = cp.clone();
    damaged[136] ^= 1;
    sql.execute("UPDATE head SET published=?", [&damaged])
        .unwrap();
    fails(&path, None, "published");
    sql.execute(
        "UPDATE head SET published=?, pending=?",
        rusqlite::params![cp, [&cp[..4763], &[0, 0]].concat()],
    )
    .unwrap();
    fails(&path, None, "pending");
}

#[test]
fn never_creates_migrates_or_repairs_and_requires_the_configured_pins() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    assert!(audit(&path, None).is_err());
    assert!(!path.exists());
    drop(create(&path, 3));
    Connection::open(&path)
        .unwrap()
        .execute_batch("DROP TABLE admission_id; DROP TABLE admission; PRAGMA user_version = 1;")
        .unwrap();
    let bytes = fs::read(&path).unwrap();
    assert_eq!(audit(&path, None).unwrap().size, 3);
    let other = WitnessPolicy::new(&DATA.keys, 3, 0).unwrap();
    std::assert_matches!(
        audit_log(&path, &DATA.log, other, None),
        Err(Error::Configuration)
    );
    assert_eq!(bytes, fs::read(&path).unwrap());
    let sql = Connection::open(&path).unwrap();
    assert_eq!(
        sql.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    sql.execute(
        "UPDATE identities SET leaf=zeroblob(64) WHERE id=?",
        [HISTORY.owner.as_bytes()],
    )
    .unwrap();
    drop(sql);
    let bytes = fs::read(&path).unwrap();
    fails(&path, None, &HISTORY.owner.to_string());
    assert_eq!(bytes, fs::read(&path).unwrap());
}

#[test]
fn pinpoints_damaged_frames_hashes_frontier_and_index_records() {
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("original");
    drop(create(&original, 3));
    let cases = [
        (
            "DELETE FROM tiles WHERE level=-1 AND slot=2",
            "tile -1/0 slot 2",
        ),
        (
            "INSERT INTO tiles SELECT level,idx,4,data FROM tiles WHERE level=-1 AND slot=1",
            "extra tile -1/0 slot 4",
        ),
        (
            "UPDATE tiles SET data=zeroblob(4) WHERE level=-1 AND slot=3",
            "event 2",
        ),
        (
            "UPDATE tiles SET data=(SELECT data FROM tiles WHERE level=-1 AND slot=1) WHERE level=-1 AND slot=3",
            "event 2 (key event conflicts",
        ),
        (
            "UPDATE tiles SET data=zeroblob(64) WHERE level=0 AND slot=1",
            "hash tile 0/0 slot 1",
        ),
        (
            "DELETE FROM tiles WHERE level=0 AND slot=3",
            "tile 0/0 slot 3",
        ),
        (
            "INSERT INTO tiles VALUES(7,zeroblob(8),256,zeroblob(64))",
            "extra tile 7/0 slot 256",
        ),
        ("UPDATE head SET roots=zeroblob(128)", "head frontier"),
        ("UPDATE identities SET seq=zeroblob(8)", "identity"),
        ("UPDATE identities SET ek=NULL", "identity"),
        ("DELETE FROM identities", "missing identity"),
        (
            "INSERT INTO identities VALUES(zeroblob(64),NULL,NULL,NULL)",
            "extra identity",
        ),
        ("UPDATE admission SET total=4", "admission counters"),
        (
            "INSERT INTO admission_id VALUES(zeroblob(64),1)",
            "admission counters",
        ),
        ("DELETE FROM admission", "admission counters"),
    ];
    for (i, (mutation, location)) in cases.into_iter().enumerate() {
        let path = dir.path().join(i.to_string());
        fs::copy(&original, &path).unwrap();
        Connection::open(&path)
            .unwrap()
            .execute_batch(mutation)
            .unwrap();
        fails(&path, None, location);
    }
    // Changing both fields to a self-consistent compact tree passes
    // ordinary startup, but disagrees with the leaves.
    let sql = Connection::open(&original).unwrap();
    let fake = actual_trash_keys::tlog::Frontier::restore(3, &[[0; 64]; 2]).unwrap();
    sql.execute("UPDATE head SET roots=zeroblob(128),root=?", [fake.root()])
        .unwrap();
    LogStore::open(&original, &DATA.log, policy()).unwrap();
    fails(&original, None, "frontier mismatch");
}

#[test]
fn complete_tile_and_first_slot_of_next_tile() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut db = create(&path, 0);
    for n in 0..257u32 {
        let mut seed = [0; 32];
        seed[..4].copy_from_slice(&n.to_be_bytes());
        let key = SigningKey87::from_seed(&seed).unwrap();
        let req = SigningRequest::revoke(key.verifying_key());
        let sig = mldsa_sign_with_rnd(&key, req.context(), req.message(), &[0; 32]);
        db.submit(&req.finish(&sig).unwrap()).unwrap();
    }
    let report = audit(&path, None).unwrap();
    assert_eq!((report.size, report.active, report.revoked), (257, 0, 257));
    let sql = Connection::open(&path).unwrap();
    sql.execute("UPDATE tiles SET data=zeroblob(64) WHERE level=1", [])
        .unwrap();
    fails(&path, None, "hash tile 1/0 slot 1");
}

#[test]
fn unpublished_suffix_and_explicit_zero_threshold() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let policy = WitnessPolicy::new([], 0, 0).unwrap();
    let mut db = LogStore::create(&path, &DATA.log, policy.clone()).unwrap();
    let genesis = &HISTORY.checkpoints[0];
    assert!(
        db.begin(|_, _| Some(genesis[136..4763].try_into().unwrap()))
            .unwrap()
    );
    let cp = db.get("/checkpoint").unwrap();
    db.submit(&HISTORY.entries[0]).unwrap();
    let report = audit_log(&path, &DATA.log, policy, Some(&cp)).unwrap();
    assert_eq!(
        (report.size, report.published, report.retained),
        (1, Some(0), Some(0))
    );
}

#[test]
fn reads_the_committed_snapshot_while_a_writer_has_uncommitted_changes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    drop(create(&path, 2));
    let mut sql = Connection::open(&path).unwrap();
    let tx = sql.transaction().unwrap();
    let raw = &HISTORY.entries[0];
    let mut frame = (raw.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(raw);
    *frame.last_mut().unwrap() ^= 1;
    tx.execute("UPDATE tiles SET data=? WHERE level=-1 AND slot=1", [frame])
        .unwrap();
    assert_eq!(audit(&path, None).unwrap().size, 2);
    tx.commit().unwrap();
    fails(&path, None, "event 0 (invalid key event signature)");
}
