#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;

use actual_trash_client::store::{ClientStore, Deployment};
use actual_trash_keys::{Event, Identity, decode_revoke};
use actual_trash_messages::{CHUNK_SIZE, DecapsulationKey1024};
use key_events::{
    EVENTS, KEYS,
    checkpoints::{DATA, VECTORS},
    client::stream,
    log::Log,
    vector::Vector,
};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};
use tempfile::{TempDir, tempdir};

const TLS: Vector = Vector(include_str!("../../vectors/https.txt"));
const CLI: Vector = Vector(include_str!("../../vectors/cli.txt"));
const LOCAL: Vector = Vector(include_str!("../../vectors/client-local.txt"));
const EMPTY: Vector = Vector(include_str!("../../vectors/sign-0.txt"));
const CONFIG: &str = "store='client.store'
ca='roots.pem'
stale_after_seconds=3600
threshold=0
[log]
key='log.vk'
url='https://127.0.0.1:1'
";

fn fixture() -> TempDir {
    let dir = tempdir().unwrap();
    let path = dir.path().join("profile");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("profile.toml"), CONFIG).unwrap();
    fs::write(path.join("roots.pem"), TLS.bytes_vec("ca")).unwrap();
    fs::write(path.join("log.vk"), VECTORS.bytes_vec("log_vk")).unwrap();
    dir
}

fn cli(root: &Path, args: &[&str], input: &[u8], code: i32) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_actual-trash"))
        .current_dir(root)
        .args(["--config", "profile/profile.toml"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let result = std::thread::scope(|scope| {
        scope.spawn(move || {
            if let Err(err) = stdin.write_all(input) {
                assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            }
        });
        child.wait_with_output().unwrap()
    });
    assert_eq!(
        result.status.code(),
        Some(code),
        "{args:?} {}",
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

fn owner() -> String {
    KEYS.field("id").into()
}

#[test]
fn python_transcript() {
    let dir = fixture();
    let root = dir.path();
    fs::write(root.join("seed"), KEYS.bytes_vec("mldsa_seed")).unwrap();
    fs::write(root.join("cert"), EVENTS.field("revoke_text")).unwrap();
    fs::write(root.join("empty"), []).unwrap();
    fs::write(root.join("flat"), EMPTY.bytes_vec("flat")).unwrap();
    for line in CLI.0.lines() {
        let (name, _) = line.split_once(" = ").unwrap();
        let record = String::from_utf8(CLI.bytes_vec(name)).unwrap();
        let fields: Vec<_> = record.split('\0').collect();
        let [argv, status, out, err] = fields.as_slice() else {
            panic!("bad transcript {name}")
        };
        let args = argv.split_ascii_whitespace().collect::<Vec<_>>();
        let result = cli(root, &args, &[], status.parse().unwrap());
        assert_eq!(result.stdout, out.as_bytes(), "{name} stdout");
        assert_eq!(result.stderr, err.as_bytes(), "{name} stderr");
    }
}

#[test]
fn bad_profiles_and_local_pin_changes_fail_closed() {
    let dir = fixture();
    let root = dir.path();
    let profile = root.join("profile/profile.toml");
    for invalid in [
        CONFIG.replace("https://", "ftp://"),
        CONFIG.replace("ca='roots.pem'\n", ""),
        CONFIG.replace("threshold=0", "threshold=1"),
        CONFIG.replace("threshold=0", "threshold=0\nunknown=1"),
        CONFIG.replace("stale_after_seconds=3600", "stale_after_seconds=-1"),
        CONFIG.replace("threshold=0", "threshold=0\nthreshold=1"),
    ] {
        fs::write(&profile, invalid).unwrap();
        cli(root, &["init"], &[], 2);
        assert!(!root.join("profile/client.store").exists());
    }
    fs::write(&profile, CONFIG).unwrap();
    cli(root, &["init"], &[], 0);
    assert!(!root.join("client.store").exists());
    fs::write(&profile, CONFIG.replace("https://", "http://")).unwrap();
    cli(root, &["status"], &[], 2);
    fs::write(&profile, CONFIG.replace(":1'", ":2'")).unwrap();
    cli(root, &["status"], &[], 2);
    fs::write(&profile, CONFIG).unwrap();
    fs::write(root.join("profile/log.vk"), VECTORS.bytes_vec("w0_vk")).unwrap();
    cli(root, &["identity", "generate"], &[], 2);
}

#[test]
fn deployment_keys_cannot_double_as_user_identities() {
    let dir = fixture();
    let root = dir.path();
    let profile = root.join("profile/profile.toml");
    let config = CONFIG.replace("threshold=0", "threshold=1")
        + "[[witnesses]]\nurl='https://witness.test'\nkey='witness.vk'\n";
    fs::write(&profile, config).unwrap();
    let witness = root.join("profile/witness.vk");
    fs::write(&witness, VECTORS.bytes_vec("log_vk")).unwrap();
    cli(root, &["init"], &[], 2);
    assert!(!root.join("profile/client.store").exists());

    fs::write(&witness, VECTORS.bytes_vec("w0_vk")).unwrap();
    cli(root, &["init"], &[], 0);
    for key in ["log_seed", "w0_seed"] {
        let result = cli(root, &["identity", "import"], &VECTORS.bytes_vec(key), 3);
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8(result.stderr)
                .unwrap()
                .contains("pinned log or witness key")
        );
    }
    assert!(cli(root, &["identity", "list"], &[], 0).stdout.is_empty());
    fs::write(&witness, VECTORS.bytes_vec("w1_vk")).unwrap();
    cli(root, &["status"], &[], 2);
}

#[test]
fn seed_and_certificate_pipes_are_exact() {
    let dir = fixture();
    let root = dir.path();
    cli(root, &["init"], &[], 0);
    for n in [0, 31, 33] {
        assert!(
            cli(root, &["identity", "import"], &vec![1; n], 2)
                .stdout
                .is_empty()
        );
    }
    let id = owner();
    let key = KEYS.bytes_vec("mldsa_seed");
    let imported = cli(root, &["identity", "import"], &key, 0);
    assert_eq!(imported.stdout, format!("{id}\n").as_bytes());
    let cert = cli(root, &["revoke", "export", &id], &[], 0).stdout;
    let decoded = decode_revoke(std::str::from_utf8(&cert).unwrap()).unwrap();
    assert_eq!(decoded.identity().to_string(), id);
    assert_eq!(
        Event::parse(decoded.as_bytes())
            .unwrap()
            .identity()
            .to_string(),
        id
    );
    for bad in [&cert[..cert.len() - 1], &[cert.as_slice(), b"\n"].concat()] {
        cli(root, &["revoke", "import"], bad, 3);
    }
    cli(
        root,
        &["contact", "add", "owner", &id.to_uppercase()],
        &[],
        2,
    );
    cli(root, &["contact", "add", "me", &id], &[], 0);
    cli(root, &["contact", "remove", "me", &id], &[], 0);
    assert!(cli(root, &["contact", "list"], &[], 0).stdout.is_empty());
    cli(root, &["revoke", "import"], &cert, 0);
    assert!(
        cli(root, &["sign", "--from", &id], b"body", 3)
            .stdout
            .is_empty()
    );
}

fn deployment() -> Deployment<'static> {
    Deployment {
        log: (&DATA.log, "https://127.0.0.1:1"),
        witnesses: Vec::new(),
        threshold: 0,
        faults: 0,
    }
}

// Restore the published local key without a network, then take even
// the PEM trust roots away for all Messages commands.
fn published(root: &Path) {
    let path = root.join("profile/client.store");
    let mut store = ClientStore::create(path, deployment()).unwrap();
    store.import_identity(&KEYS.bytes("mldsa_seed")).unwrap();
    let key = DecapsulationKey1024::from_seed(&KEYS.bytes("kem_seed_0")).unwrap();
    let raw = EVENTS.bytes_vec("initial");
    store.authorize_with_key(&raw, &key).unwrap();
    let mut log = Log::default();
    log.append(&raw);
    store
        .ingest(&LOCAL.bytes_vec("checkpoint_1"), 10, |round| {
            stream(round.checks(None)?.verify(|_| None)?, &log, 777)
        })
        .unwrap();
    fs::remove_file(root.join("profile/roots.pem")).unwrap();
}

#[test]
fn offline_signed_files_ranges_pipes_and_atomic_outputs() {
    let dir = fixture();
    let root = dir.path();
    published(root);
    let id = owner();
    let mut bytes = vec![1u8; CHUNK_SIZE + 4];
    bytes[CHUNK_SIZE..].copy_from_slice(b"test");
    fs::write(root.join("file"), &bytes).unwrap();
    let flat = cli(root, &["sign", "--from", &id], &bytes, 0).stdout;
    cli(
        root,
        &["verify", "--signature", "-", "file", "--signer", &id],
        &flat,
        0,
    );
    cli(root, &["verify", "--signature", "-"], &[], 2);
    let sign = ["sign", "--from", &id, "--indexed", "file", "-o", "idx"];
    cli(root, &sign, &[], 0);
    let sig = fs::read(root.join("idx")).unwrap();
    cli(root, &sign, &[], 1);
    assert_eq!(fs::read(root.join("idx")).unwrap(), sig);
    let copy = cli(
        root,
        &["verify", "--signature", "idx", "-o", "-"],
        &bytes,
        0,
    );
    assert_eq!(copy.stdout, bytes);
    let offset = format!("{}:5", CHUNK_SIZE - 1);
    let range = ["verify", "--signature", "idx", "--range", &offset, "file"];
    assert_eq!(cli(root, &range, &[], 0).stdout, b"\x01test");
    cli(
        root,
        &["verify", "--signature", "idx", "--range", "9999999", "file"],
        &[],
        3,
    );
    bytes[CHUNK_SIZE] ^= 1;
    fs::write(root.join("file"), &bytes).unwrap();
    assert!(cli(root, &range, &[], 3).stdout.is_empty());
    cli(
        root,
        &["verify", "--signature", "idx", "-o", "invalid", "file"],
        &[],
        3,
    );
    assert!(!root.join("invalid").exists());
}

#[test]
fn discard_by_full_public_key_hash_is_offline_and_prevents_self_delivery() {
    let dir = fixture();
    let root = dir.path();
    published(root);
    let id = owner();
    let hash = KEYS.field("pkh_kem_0");
    let keys = || cli(root, &["receiver-keys", &id], &[], 0).stdout;
    assert_eq!(keys(), format!("Active {hash}\n").as_bytes());
    let encrypt = ["encrypt", "--from", &id, "--self"];
    let frame = cli(root, &encrypt, b"message", 0).stdout;
    cli(root, &["discard-key", &id, &hash[..16]], &[], 2);
    cli(root, &["discard-key", &id, KEYS.field("pkh_kem_1")], &[], 3);
    cli(root, &["discard-key", &id, hash], &[], 0);
    assert!(keys().is_empty());
    cli(root, &["discard-key", &id, hash], &[], 3);
    assert!(cli(root, &encrypt, b"message", 3).stdout.is_empty());
    assert!(cli(root, &["decrypt"], &frame, 3).stdout.is_empty());
}

#[test]
fn offline_encryption_range_and_authentication() {
    let dir = fixture();
    let root = dir.path();
    published(root);
    let id = owner();
    cli(root, &["contact", "add", "me", &id], &[], 0);
    let frame = cli(
        root,
        &["encrypt", "--from", &id, "--to", "me", "--self"],
        b"message",
        0,
    )
    .stdout;
    assert_eq!(cli(root, &["authenticate"], &frame, 0).stdout, b"7\n");
    let result = cli(root, &["decrypt"], &frame, 0);
    assert_eq!(result.stdout, b"message");
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("key=Active")
    );
    fs::write(root.join("message"), &frame).unwrap();
    assert_eq!(
        cli(root, &["decrypt", "--range", "1:3", "message"], &[], 0).stdout,
        b"ess"
    );
    assert_eq!(
        cli(root, &["decrypt", "--range", "3", "message"], &[], 0).stdout,
        b"sage"
    );
    assert!(
        cli(root, &["decrypt", "--range", "8:0", "message"], &[], 3)
            .stdout
            .is_empty()
    );
    cli(root, &["decrypt", "--range", "0"], &[], 2);
    let bad = &frame[..frame.len() - 1];
    cli(root, &["decrypt", "-o", "plaintext"], bad, 3);
    assert!(!root.join("plaintext").exists());
    assert!(cli(root, &["decrypt"], bad, 3).stdout.is_empty());
    cli(root, &["decrypt", "-o", "plaintext"], &frame, 0);
    assert_eq!(fs::read(root.join("plaintext")).unwrap(), b"message");
}

#[test]
fn a_late_decryption_error_withholds_the_entire_requested_range() {
    let dir = fixture();
    let root = dir.path();
    published(root);
    let mut frame = cli(
        root,
        &["encrypt", "--from", &owner(), "--self"],
        &vec![7; 2 * CHUNK_SIZE],
        0,
    )
    .stdout;
    // Damage the second ciphertext chunk. The first is still readable alone.
    frame[CHUNK_SIZE + CHUNK_SIZE / 2] ^= 1;
    fs::write(root.join("damaged"), frame).unwrap();
    assert_eq!(
        cli(root, &["decrypt", "--range", "0:1", "damaged"], &[], 0).stdout,
        [7]
    );
    let range = format!("{}:2", CHUNK_SIZE - 1);
    let rejected = cli(root, &["decrypt", "--range", &range, "damaged"], &[], 3);
    assert!(rejected.stdout.is_empty());
}

#[test]
fn failed_submission_keeps_exact_retry_and_rejects_unintended_replacement() {
    let dir = fixture();
    let root = dir.path();
    cli(root, &["init"], &[], 0);
    let id: Identity = std::str::from_utf8(&cli(root, &["identity", "generate"], &[], 0).stdout)
        .unwrap()
        .trim_end()
        .parse()
        .unwrap();
    let pending = || {
        ClientStore::open(root.join("profile/client.store"), deployment())
            .unwrap()
            .pending_publish(id)
            .unwrap()
            .unwrap()
    };
    cli(root, &["publish", &id.to_string()], &[], 4);
    let signed = pending();
    cli(root, &["publish", &id.to_string()], &[], 3);
    cli(root, &["retry", &id.to_string()], &[], 4);
    assert_eq!(pending(), signed);
    cli(
        root,
        &["publish", &id.to_string(), "--replace-pending"],
        &[],
        4,
    );
    assert_ne!(pending(), signed);
}

#[test]
fn check_every_coexisting_policy_without_opening_private_state() {
    let dir = fixture();
    let root = dir.path();
    let folder = root.join("profile");
    let make = |name: &str, ids: &[u8], k: usize, f: usize| {
        let mut profile = CONFIG.replace("threshold=0", &format!("threshold={k}\nfaults={f}"));
        for i in ids {
            let key = format!("w{i}.vk");
            fs::write(folder.join(&key), [*i; 2592]).unwrap();
            profile.push_str(&format!(
                "[[witnesses]]\nkey='{key}'\nurl='https://w{i}.test'\n"
            ));
        }
        fs::write(folder.join(name), profile).unwrap();
    };
    make("profile.toml", &[1, 2, 3, 4], 4, 3);
    make("a", &[2, 1], 2, 1);
    make("b", &[3, 4], 2, 1);
    let compare = |paths: &[&str], code| {
        let args = [&["check-policy", "--shared-faults", "0"][..], paths].concat();
        String::from_utf8(cli(root, &args, &[], code).stdout).unwrap()
    };
    // Both candidates intersect the initial policy but not each other.
    let report = compare(&["profile/a", "profile/b"], 3);
    assert_eq!(report.lines().count(), 3);
    for (line, pair) in report.lines().zip(["0,1", "0,2", "1,2"]) {
        assert!(line.starts_with(&format!("pair={pair} ")));
        assert!(line.ends_with(if pair == "1,2" {
            "compatible=false"
        } else {
            "compatible=true"
        }));
    }
    make("profile.toml", &[1, 2, 3, 4], 3, 1);
    make("new", &[1, 2, 3, 5], 3, 1);
    assert!(compare(&["profile/new"], 0).contains("quorums=1 "));
    cli(
        root,
        &["check-policy", "--shared-faults", "1", "profile/new"],
        &[],
        3,
    );
    make("profile.toml", &[1, 2], 2, 0);
    make("new", &[1, 2, 3], 3, 0);
    assert!(
        compare(&["profile/new"], 3)
            .contains("quorums=2 responses_a_quorum_b=1 responses_b_quorum_a=0")
    );
    make("unwitnessed", &[], 0, 0);
    compare(&["profile/unwitnessed"], 3);
    make("duplicate", &[1, 1], 2, 0);
    compare(&["profile/duplicate"], 2);
    fs::write(folder.join("other"), CONFIG.replace("log.vk", "w1.vk")).unwrap();
    compare(&["profile/other"], 2);
    assert!(!folder.join("client.store").exists());
}

#[test]
fn trusted_authorization_files_are_bound_to_owner_and_never_overwritten() {
    let dir = fixture();
    let root = dir.path();
    let id = owner();
    cli(root, &["init"], &[], 0);
    cli(
        root,
        &["identity", "import"],
        &KEYS.bytes_vec("mldsa_seed"),
        0,
    );
    let fixtures = Vector(include_str!("../../vectors/authorizations.txt"));
    let bytes = fixtures.bytes_vec("both");
    fs::write(root.join("history"), &bytes).unwrap();
    let import = ["identity", "import-authorizations", &id, "history"];
    assert_eq!(cli(root, &import, &[], 0).stdout, b"added=2\n");
    assert_eq!(cli(root, &import, &[], 0).stdout, b"added=0\n");
    let other = cli(root, &["identity", "generate"], &[], 0);
    let other = std::str::from_utf8(&other.stdout).unwrap().trim();
    cli(
        root,
        &["identity", "import-authorizations", other, "history"],
        &[],
        3,
    );
    let export = ["identity", "export-authorizations", &id, "-o", "saved"];
    cli(root, &export, &[], 0);
    cli(root, &export, &[], 1);
    assert_eq!(fs::read(root.join("saved")).unwrap(), bytes);
}

#[path = "../../test-support/client_store.rs"]
mod client_store;

// Only tests inject raw records into a disposable store. The store's
// public API must never enroll an arbitrary CryptoKit representation.
fn enclave_fixture(
    path: &Path,
    vk: &actual_trash_messages::VerifyingKey87,
    data: &[u8],
) -> Identity {
    let id = Identity::from(vk);
    let mut f = client_store::Fixture::read(path);
    f.fields.push((5, [&id.as_bytes()[..], &[2]].concat()));
    f.fields
        .push((9, [&id.as_bytes()[..], &[2], vk.as_bytes(), data].concat()));
    f.save(path);
    id
}

#[test]
fn hardware_identities_without_an_interactive_device() {
    use actual_trash_client::store::Publication;
    use actual_trash_messages::{SigningKey87, sign};

    for (token, description, enabled) in [
        (
            true,
            "yubikey serial=1234 slot=9c",
            cfg!(feature = "yubikey"),
        ),
        (
            false,
            "secure-enclave",
            cfg!(all(target_os = "macos", feature = "secure-enclave")),
        ),
    ] {
        let dir = fixture();
        let root = dir.path();
        let path = root.join("profile/client.store");
        let mut store = ClientStore::create(&path, deployment()).unwrap();
        let signing = SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap();
        let id = if token {
            store.attach_yubikey(&signing, 1234, 0x9c).unwrap()
        } else {
            drop(store);
            let id = enclave_fixture(&path, signing.verifying_key(), b"private test reference");
            store = ClientStore::open(&path, deployment()).unwrap();
            id
        };
        let pending = store
            .prepare_publish(&signing, Publication::Rotate)
            .unwrap();
        let event = Event::parse(&pending).unwrap();
        assert_eq!(event.identity(), id);
        assert!(event.verify().unwrap().encapsulation_key().is_some());
        drop(store);

        let text = id.to_string();
        let list = cli(root, &["identity", "list"], &[], 0);
        assert_eq!(
            String::from_utf8(list.stdout).unwrap(),
            format!(
                "{text} state=unregistered pending=true retention=2 alerts=0 signer={description}\n"
            )
        );
        cli(root, &["status"], &[], 0);
        let file = b"hello".as_slice();
        fs::write(root.join("sig"), sign(&signing, file).unwrap().as_slice()).unwrap();
        assert_eq!(
            cli(root, &["verify", "--signature", "sig"], file, 0).stdout,
            b"5\n"
        );
        cli(
            root,
            &["identity", "export-authorizations", &text, "-o", "backup"],
            &[],
            0,
        );

        for args in [
            &["--automated", "sign", "--from", &text, "-o", "output"][..],
            &[
                "--automated",
                "encrypt",
                "--self",
                "--from",
                &text,
                "-o",
                "output",
            ],
            &["--automated", "revoke", "export", &text, "-o", "output"],
            &["--automated", "publish", &text, "--replace-pending"],
        ] {
            let output = cli(root, args, &[], 3);
            assert_eq!(output.stderr, b"actual-trash: operation rejected\n");
            assert!(output.stdout.is_empty());
            assert!(!root.join("output").exists());
        }
        if !enabled {
            let refused = cli(root, &["sign", "--from", &text, "-o", "output"], file, 1);
            assert!(
                String::from_utf8(refused.stderr)
                    .unwrap()
                    .contains("feature")
            );
            assert!(!root.join("output").exists());
        }

        // The fixture's loopback server is offline. Only submission should fail.
        cli(root, &["--automated", "retry", &text], &[], 4);
        let store = ClientStore::open(path, deployment()).unwrap();
        assert_eq!(store.pending_publish(id).unwrap(), Some(pending));
        assert_eq!(store.local().unwrap().receiver_keys().count(), 1);
    }
}
