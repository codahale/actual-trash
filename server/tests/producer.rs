//! Operator provisioning and offline auditing of log reservations.
#![forbid(unsafe_code)]

use actual_trash_keys::{Event, Identity, SigningRequest, certificate::Body};
use actual_trash_server::storage::log::{Config, Limits, Log};
use std::{fs, path::Path, process::Command};
use verified_garbage::mldsa87::SigningKey87;

fn key(seed: u8) -> SigningKey87 {
    SigningKey87::from_seed(&[seed; 32]).unwrap()
}

fn provision(root: &Path) {
    fs::write(root.join("seed"), [1; 32]).unwrap();
    for (name, seed) in [("log", 1), ("witness", 2), ("other", 3)] {
        fs::write(root.join(name), key(seed).verifying_key().as_bytes()).unwrap();
    }
}

fn run(root: &Path, args: &[&str], success: bool) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_actual-trash-producer"))
        .current_dir(root)
        .args(["--db", "db", "--independent", "record"])
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.success(), success, "{args:?} {err}");
    if success {
        assert!(err.is_empty(), "{err}");
    } else {
        assert!(output.stdout.is_empty());
        assert!(!err.is_empty());
    }
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn provision_once_with_fixed_pins() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    provision(root);
    let init = |log, witness, k, ok| {
        run(
            root,
            &[
                "--signing-seed",
                "seed",
                "--signing-vk",
                log,
                "--witness",
                witness,
                "--threshold",
                k,
                "init",
            ],
            ok,
        )
    };
    init("other", "witness", "1", false);
    init("log", "log", "1", false);
    init("log", "witness", "0", false);
    init("log", "witness=https://witness.test/", "1", false);
    for invalid in [
        ["--faults", "1"],
        ["--witness", "witness=https://another.test"],
    ] {
        run(
            root,
            &[PUBLIC, &["--signing-seed", "seed"], &invalid, &["init"]].concat(),
            false,
        );
    }
    assert!(!root.join("db").exists());
    assert!(!root.join("record").exists());
    init("log", "witness=https://witness.test", "1", true);
    init("log", "witness", "1", false);
    let audit = |witness, ok| {
        run(
            root,
            &[
                "--signing-vk",
                "log",
                "--witness",
                witness,
                "--threshold",
                "1",
                "audit",
            ],
            ok,
        )
    };
    audit("other", false);
    assert_eq!(
        audit("witness", true),
        "admitted=0 published=none pending=0\n"
    );
    fs::remove_file(root.join("db")).unwrap();
    init("log", "witness", "1", false);
}

const PUBLIC: &[&str] = &[
    "--signing-vk",
    "log",
    "--witness",
    "witness",
    "--threshold",
    "1",
];

#[test]
fn audit_tracks_admissions_publication_and_reservation_without_a_seed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    provision(root);
    let seed = &["--signing-seed", "seed"][..];
    run(root, &[PUBLIC, seed, &["init"]].concat(), true);
    run(root, &[PUBLIC, seed, &["audit"]].concat(), false);
    fs::remove_file(root.join("seed")).unwrap();

    let signer = key(1);
    let witness = key(2);
    let log = Log::open(Config {
        db: root.join("db"),
        independent: root.join("record"),
        log: signer.verifying_key().clone(),
        witnesses: vec![witness.verifying_key().clone()],
        threshold: 1,
        faults: 0,
    })
    .unwrap();
    let genesis = log.prepare(&signer, false).unwrap().unwrap();
    let mut reply = 1_u64.to_be_bytes().to_vec();
    reply.extend(
        witness
            .sign(&genesis.body.timestamped(1), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    assert!(
        log.collect(
            &genesis.body,
            Identity::from(witness.verifying_key()),
            &reply
        )
        .unwrap()
    );
    let mut cert = log.snapshot().unwrap().unwrap().certificate().to_vec();
    let owner = key(4);
    let req = SigningRequest::revoke(owner.verifying_key());
    let sig = owner.sign(req.message(), req.context()).unwrap();
    let raw = req.finish(&sig).unwrap();
    let event = Event::parse(&raw).unwrap().verify().unwrap();
    log.admit(&event, Limits::default(), 1).unwrap();
    assert_eq!(
        log.prepare(&signer, false)
            .unwrap()
            .unwrap()
            .body
            .tree_size(),
        1
    );
    drop(log);

    let args = [PUBLIC, &["audit", "--checkpoint", "saved"]].concat();
    fs::write(root.join("saved"), &cert).unwrap();
    assert_eq!(run(root, &args, true), "admitted=1 published=0 pending=1\n");
    *cert.last_mut().unwrap() ^= 1;
    fs::write(root.join("saved"), &cert).unwrap();
    run(root, &args, false);
    fs::write(root.join("saved"), vec![0; 16 * 1024]).unwrap();
    run(root, &args, false);
    fs::remove_file(root.join("record")).unwrap();
    run(root, &[PUBLIC, &["audit"]].concat(), false);
}

#[test]
fn reject_zero_limits_before_serving() {
    let dir = tempfile::tempdir().unwrap();
    for option in [
        "--max-publications",
        "--max-revocations",
        "--max-per-identity",
        "--max-per-ip",
        "--window-seconds",
        "--interval-seconds",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_actual-trash-producer"))
            .current_dir(dir.path())
            .args([
                "--db",
                "db",
                "--independent",
                "record",
                "--threshold",
                "1",
                "--witness",
                "witness=https://witness.test",
                "--signing-seed",
                "seed",
                "serve",
                "--plaintext",
                "--listen",
                "127.0.0.1:0",
                option,
                "0",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8(output.stderr).unwrap().contains(option));
    }
}
