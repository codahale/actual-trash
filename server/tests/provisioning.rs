#![forbid(unsafe_code)]

#[path = "../../test-support/vector.rs"]
pub mod vector;

use std::{fs, path::Path, process::Command};
use vector::Vector;

const KEYS: Vector = Vector(include_str!("../../vectors/provisioning.txt"));
const CERTIFICATES: Vector = Vector(include_str!("../../vectors/certificates.txt"));
const KEYGEN: &str = env!("CARGO_BIN_EXE_actual-trash-keygen");
const LOG: &str = env!("CARGO_BIN_EXE_actual-trash-log");
const DIRECTORY: &str = env!("CARGO_BIN_EXE_actual-trash-directory");
const WITNESS: &str = env!("CARGO_BIN_EXE_actual-trash-witness");

fn run(root: &Path, binary: &str, args: &[&str], ok: bool) -> String {
    let result = Command::new(binary)
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert_eq!(
        result.status.code(),
        Some(if ok { 0 } else { 1 }),
        "{args:?} {stderr}"
    );
    if ok {
        assert!(stderr.is_empty());
        String::from_utf8(result.stdout).unwrap()
    } else {
        assert!(result.stdout.is_empty());
        assert!(!stderr.contains(KEYS.field("seed")));
        stderr
    }
}

#[test]
fn exported_key_and_fingerprints_match_openssl() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("seed"), KEYS.bytes::<32>("seed")).unwrap();
    let expected = format!("{}\n", KEYS.field("fingerprint"));
    assert_eq!(
        run(root, KEYGEN, &["public", "seed", "op.vk"], true),
        expected
    );
    let mut vk = fs::read(root.join("op.vk")).unwrap();
    assert_eq!(vk, KEYS.bytes_vec("vk"));
    assert_eq!(run(root, KEYGEN, &["fingerprint", "op.vk"], true), expected);
    *vk.last_mut().unwrap() ^= 1;
    fs::write(root.join("op.vk"), vk).unwrap();
    assert_eq!(
        run(root, KEYGEN, &["fingerprint", "op.vk"], true),
        format!("{}\n", KEYS.field("changed_fingerprint"))
    );
    run(root, KEYGEN, &["public", "seed", "seed"], false);
    assert_eq!(fs::read(root.join("seed")).unwrap(), KEYS.bytes_vec("seed"));
}

#[test]
fn generate_is_private_and_export_is_repeatable() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let id = run(root, KEYGEN, &["generate", "new.seed"], true);
    assert_eq!(id.len(), 129);
    let secret = fs::read(root.join("new.seed")).unwrap();
    assert_eq!(secret.len(), 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(root.join("new.seed"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    run(root, KEYGEN, &["generate", "new.seed"], false);
    assert_eq!(fs::read(root.join("new.seed")).unwrap(), secret);
    for output in ["one", "two"] {
        assert_eq!(run(root, KEYGEN, &["public", "new.seed", output], true), id);
        assert_eq!(run(root, KEYGEN, &["fingerprint", output], true), id);
    }
    assert_eq!(
        fs::read(root.join("one")).unwrap(),
        fs::read(root.join("two")).unwrap()
    );
    let another = run(root, KEYGEN, &["generate", "other.seed"], true);
    assert_ne!(id, another);
}

#[test]
fn malformed_files_do_not_create_outputs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for len in [0, 31, 33, 2591, 2593] {
        fs::write(root.join("invalid"), vec![0; len]).unwrap();
        run(root, KEYGEN, &["public", "invalid", "out"], false);
        run(root, KEYGEN, &["fingerprint", "invalid"], false);
        assert!(!root.join("out").exists());
    }
}

#[test]
fn provisioning_refuses_mismatched_pins_and_role_reuse_before_writing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("seed"), KEYS.bytes_vec("seed")).unwrap();
    fs::write(root.join("own"), KEYS.bytes_vec("vk")).unwrap();
    fs::write(root.join("other"), CERTIFICATES.bytes_vec("w0_vk")).unwrap();
    fs::create_dir(root.join("records")).unwrap();

    for (pin, peer) in [("other", "other"), ("own", "own")] {
        let signer = ["--signing-seed", "seed", "--signing-vk", pin];
        let log = [
            "--db",
            "log.db",
            "--independent",
            "log.record",
            "--threshold",
            "1",
            "--witness",
            &format!("{peer}=https://witness.test"),
            "init",
        ];
        let witness = [
            "--checkpoint-dir",
            "records",
            "--log",
            &format!("{peer}=w.db"),
            "--threshold",
            "1",
            "--witness",
            "own",
            "init",
        ];
        for (binary, args) in [(LOG, log.as_slice()), (WITNESS, witness.as_slice())] {
            let result = run(root, binary, &[&signer[..], args].concat(), false);
            if pin == "other" {
                assert!(
                    result.contains("does not match pinned verification key"),
                    "{result}"
                );
            }
        }
    }

    let log = [
        "--db",
        "log.db",
        "--independent",
        "log.record",
        "--signing-seed",
        "seed",
        "--signing-vk",
        "own",
        "--witness",
        "other",
    ];
    let witness = [
        "--signing-seed",
        "seed",
        "--signing-vk",
        "own",
        "--checkpoint-dir",
        "records",
        "--log",
        "other=w.db",
        "--witness",
        "own",
    ];
    let directory = [
        "--db",
        "directory.db",
        "--log-key",
        "own",
        "--witness",
        "other",
    ];
    let roles = [
        (LOG, log.as_slice(), "other"),
        (WITNESS, witness.as_slice(), "own"),
        (DIRECTORY, directory.as_slice(), "other"),
    ];
    for (binary, args, duplicate) in roles {
        for invalid in [
            &["--threshold", "0"][..],
            &["--threshold", "1", "--faults", "1"],
            &["--threshold", "2", "--witness", duplicate],
        ] {
            run(root, binary, &[args, invalid, &["init"]].concat(), false);
        }
    }
    for name in ["log.db", "log.record", "w.db", "directory.db"] {
        assert!(!root.join(name).exists());
    }
    assert_eq!(fs::read_dir(root.join("records")).unwrap().count(), 0);
    for (binary, args, _) in roles {
        run(
            root,
            binary,
            &[args, &["--threshold", "1", "init"]].concat(),
            true,
        );
    }
    assert_eq!(
        fs::metadata(root.join("w.db")).unwrap().len(),
        2 * actual_trash_server::validating::MAX_RECORD_BYTES as u64
    );
    let records: Vec<_> = fs::read_dir(root.join("records"))
        .unwrap()
        .map(|f| f.unwrap().path())
        .collect();
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .any(|p| p.extension().is_none() && fs::metadata(p).unwrap().len() == 2 * 4 * 1024)
    );
    assert!(
        records
            .iter()
            .any(|p| p.extension().is_some_and(|ext| ext == "lock")
                && fs::metadata(p).unwrap().len() == 0)
    );
}
