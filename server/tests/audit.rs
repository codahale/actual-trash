//! Strict read-only audit of complete and damaged journals.
#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;

use actual_trash_keys::{
    SigningRequest,
    checkpoint::{WitnessPolicy, WitnessedCheckpoint},
};
use actual_trash_server::{Error, LogStore, Report, audit_log};
use key_events::{
    checkpoints::{DATA, VECTORS},
    client::{HISTORY, witness},
    server::policy,
    vector::{Vector, mldsa_sign_with_rnd},
};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use verified_garbage::hashes::sha512::Sha512;
use verified_garbage::mldsa87::SigningKey87;

const LOG: Vector = Vector(include_str!("../../vectors/log-server.txt"));
const AUDIT: Vector = Vector(include_str!("../../vectors/audit.txt"));
const ORDER: [usize; 5] = [0, 1, 5, 8, 7];

fn create(path: &Path, n: usize) -> LogStore<'static> {
    let mut store = LogStore::create(path, &DATA.log, policy()).unwrap();
    for &i in &ORDER[..n] {
        store.submit(&HISTORY.entries[i]).unwrap();
    }
    store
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
fn public_only_cli_sees_committed_journal_and_matches_every_reference_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = root.join("log.db");
    fs::write(root.join("log.vk"), DATA.log.as_bytes()).unwrap();
    for (i, key) in DATA.keys.iter().enumerate() {
        fs::write(root.join(format!("w{i}.vk")), key.as_bytes()).unwrap();
    }
    let mut store = create(&path, 0);
    check_report(root, &["audit"], "report_0");
    let cp2 = LOG.bytes_vec("checkpoint_2");
    let cp5 = LOG.bytes_vec("checkpoint_5");
    for (n, event) in (1..).zip(ORDER) {
        store.submit(&HISTORY.entries[event]).unwrap();
        if n == 2 || n == 5 {
            let cp = if n == 2 { &cp2 } else { &cp5 };
            store
                .begin(|_, _| Some(cp[136..4763].try_into().unwrap()))
                .unwrap();
            store.accept(witness(2), &cp[4829..9464]).unwrap();
            if n == 2 {
                assert!(
                    store
                        .accept(witness(0), cp.last_chunk::<4635>().unwrap())
                        .unwrap()
                );
                fs::write(root.join("retained"), store.get("/checkpoint").unwrap()).unwrap();
            }
        }
        assert_eq!(
            store.frontier().unwrap().roots().as_flattened(),
            AUDIT.bytes_vec(&format!("frontier_{n}"))
        );
        check_report(root, &["audit"], &format!("report_{n}"));
    }
    assert!(
        store
            .accept(witness(0), cp5.last_chunk::<4635>().unwrap())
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
    let mut store = create(&path, 2);
    fails(&path, Some(&cp2), "missing published");
    publish(&mut store, &cp2);
    assert_eq!(audit(&path, None).unwrap().size, 2);
    fails(&path, Some(&cp5), "rollback");
    for &i in &ORDER[2..] {
        store.submit(&HISTORY.entries[i]).unwrap();
    }
    assert_eq!(audit(&path, Some(&cp2)).unwrap().size, 5);
    fails(&path, Some(&cp5), "rollback");
    publish(&mut store, &cp5);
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

fn publish(store: &mut LogStore<'_>, cp: &[u8]) {
    assert!(
        !store
            .begin(|_, _| Some(cp[136..4763].try_into().unwrap()))
            .unwrap()
    );
    assert!(!store.accept(witness(2), &cp[4829..9464]).unwrap());
    assert!(
        store
            .accept(witness(0), cp.last_chunk::<4635>().unwrap())
            .unwrap()
    );
}

// Recompute the last checksum so invalid signed content and invalid transitions
// reach semantic replay, including in the final record.
fn damage(path: &Path, start: usize, change: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut data = fs::read(path).unwrap();
    let end = data.len() - 64;
    change(&mut data[start..end]);
    let hash = Sha512::digest(&data[start - 64..end]);
    data[end..].copy_from_slice(&hash);
    fs::write(path, &data).unwrap();
    data
}

#[test]
fn checks_log_and_witness_signatures_and_pending_prefix_before_the_head() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut store = create(&path, 2);
    let len = || fs::metadata(&path).unwrap().len() as usize;
    let cp = LOG.bytes_vec("checkpoint_2");
    let checkpoint = len();
    store
        .begin(|_, _| Some(cp[136..4763].try_into().unwrap()))
        .unwrap();
    let signed = fs::read(&path).unwrap();
    let witness_start = len();
    store.accept(witness(2), &cp[4829..9464]).unwrap();
    let partial = fs::read(&path).unwrap();
    store.submit(&HISTORY.entries[5]).unwrap();
    store.submit(&HISTORY.entries[8]).unwrap();
    drop(store);
    assert_eq!(audit(&path, None).unwrap().pending, Some(2));
    for (start, bytes) in [(checkpoint, &signed), (witness_start, &partial)] {
        fs::write(&path, bytes).unwrap();
        let broken = damage(&path, start, |data| *data.last_mut().unwrap() ^= 1);
        fails(&path, None, "signature");
        assert!(LogStore::open(&path, &DATA.log, policy()).is_err());
        assert_eq!(fs::read(&path).unwrap(), broken);
    }
    fs::write(&path, &signed).unwrap();
    damage(&path, checkpoint, |data| {
        data[11..].copy_from_slice(&HISTORY.checkpoints[3][..4763])
    });
    fails(&path, None, "record 3");
}

#[test]
fn never_creates_migrates_or_repairs_and_requires_the_configured_pins() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    assert!(audit(&path, None).is_err());
    assert!(!path.exists());
    drop(create(&path, 3));
    let bytes = fs::read(&path).unwrap();
    let other = WitnessPolicy::new(&DATA.keys, 3, 0).unwrap();
    std::assert_matches!(
        audit_log(&path, &DATA.log, other, None),
        Err(Error::Configuration)
    );
    assert_eq!(bytes, fs::read(&path).unwrap());
    let mut broken = bytes.clone();
    *broken.last_mut().unwrap() ^= 1;
    for n in [0, 4, 132, bytes.len() - 1, bytes.len()] {
        fs::write(&path, &broken[..n]).unwrap();
        assert!(audit(&path, None).is_err());
        assert_eq!(fs::read(&path).unwrap(), &broken[..n]);
    }
}

#[test]
fn rejects_invalid_counts_framing_sequence_and_signed_event_transitions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut store = create(&path, 1);
    let start = fs::metadata(&path).unwrap().len() as usize;
    store.submit(&HISTORY.entries[1]).unwrap();
    drop(store);
    let valid = fs::read(&path).unwrap();
    for pos in [2, 10, 11, 12, 20, valid.len() - 65 - start] {
        fs::write(&path, &valid).unwrap();
        let broken = damage(&path, start, |data| data[pos] ^= 128);
        assert!(audit(&path, None).is_err());
        assert!(LogStore::open(&path, &DATA.log, policy()).is_err());
        assert_eq!(fs::read(&path).unwrap(), broken);
    }
    fs::write(&path, &valid).unwrap();
    damage(&path, start, |data| {
        data[24..].copy_from_slice(&HISTORY.entries[0])
    });
    fails(&path, None, "conflict");
}

#[test]
fn complete_tile_and_first_slot_of_next_tile() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut store = create(&path, 0);
    for n in 0..257u32 {
        let mut seed = [0; 32];
        seed[..4].copy_from_slice(&n.to_be_bytes());
        let key = SigningKey87::from_seed(&seed).unwrap();
        let req = SigningRequest::revoke(key.verifying_key());
        let sig = mldsa_sign_with_rnd(&key, req.context(), req.message(), &[0; 32]);
        store.submit(&req.finish(&sig).unwrap()).unwrap();
    }
    let report = audit(&path, None).unwrap();
    assert_eq!((report.size, report.active, report.revoked), (257, 0, 257));
    assert_eq!(store.frontier().unwrap().root(), report.root);
    assert_eq!(store.get("/tile/1/0.p/1").unwrap().len(), 64);
}

#[test]
fn unpublished_suffix_and_explicit_zero_threshold() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let policy = WitnessPolicy::new([], 0, 0).unwrap();
    let mut store = LogStore::create(&path, &DATA.log, policy.clone()).unwrap();
    let genesis = &HISTORY.checkpoints[0];
    assert!(
        store
            .begin(|_, _| Some(genesis[136..4763].try_into().unwrap()))
            .unwrap()
    );
    let cp = store.get("/checkpoint").unwrap();
    store.submit(&HISTORY.entries[0]).unwrap();
    let report = audit_log(&path, &DATA.log, policy, Some(&cp)).unwrap();
    assert_eq!(
        (report.size, report.published, report.retained),
        (1, Some(0), Some(0))
    );
}

#[test]
fn live_audit_observes_a_consistent_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut writer = create(&path, 2);
    let old = writer.frontier().unwrap();
    std::thread::scope(|s| {
        let reader = s.spawn(|| audit(&path, None).unwrap());
        writer.submit(&HISTORY.entries[5]).unwrap();
        let new = writer.frontier().unwrap();
        let report = reader.join().unwrap();
        assert!(
            [old, new]
                .into_iter()
                .any(|f| report.size == f.size() && report.root == f.root())
        );
    });
}

#[test]
fn replaceable_renewals_cannot_block_growth_or_rewrite_history() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut store = create(&path, 2);
    let original = LOG.bytes_vec("checkpoint_2");
    publish(&mut store, &original);
    let history = fs::read(&path).unwrap();
    let witness_key = SigningKey87::from_seed(&VECTORS.bytes("w0_seed")).unwrap();
    let renew = |t: u64| {
        let time = t.to_be_bytes();
        let msg = [time.as_slice(), &original[..136]].concat();
        let sig = witness_key
            .sign(&msg, b"actual-trash-v1 sig:log:witness")
            .unwrap();
        [time.as_slice(), &sig].concat()
    };
    let newer = renew(160);
    assert!(store.renew(witness(0), &newer).unwrap());
    assert!(!store.renew(witness(0), &newer).unwrap());
    assert!(
        !store
            .renew(witness(0), &original[original.len() - 4635..])
            .unwrap()
    );
    assert!(store.renew(witness(2), &newer).is_err());
    let refreshed = store.get("/checkpoint").unwrap();
    assert!(refreshed.ends_with(&newer));
    assert_eq!(&refreshed[..4763], &original[..4763]);
    assert_eq!(fs::read(&path).unwrap(), history);
    assert_eq!(audit(&path, Some(&refreshed)).unwrap().retained, Some(2));

    drop(store);
    let mut store = LogStore::open(&path, &DATA.log, policy()).unwrap();
    assert_eq!(store.get("/checkpoint").unwrap(), original);
    for &i in &ORDER[2..] {
        store.submit(&HISTORY.entries[i]).unwrap();
    }
    let next = LOG.bytes_vec("checkpoint_5");
    let mut concurrent = store.clone();
    store
        .begin(|_, _| {
            assert!(concurrent.renew(witness(0), &newer).unwrap());
            Some(next[136..4763].try_into().unwrap())
        })
        .unwrap();
    assert_eq!(store.get("/checkpoint").unwrap(), refreshed);
    let late = renew(220);
    assert!(store.renew(witness(0), &late).is_err());
    assert!(!store.accept(witness(2), &next[4829..9464]).unwrap());
    assert!(
        store
            .accept(witness(0), next.last_chunk::<4635>().unwrap())
            .unwrap()
    );
    assert!(store.renew(witness(0), &late).is_err());
    assert_eq!(store.get("/checkpoint").unwrap(), next);
    assert_eq!(audit(&path, Some(&refreshed)).unwrap().published, Some(5));
}
