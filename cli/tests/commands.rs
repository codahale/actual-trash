#![forbid(unsafe_code)]

use actual_trash_client::thin::{ClientStore, Deployment, Network, Publication, Selection, Status};
use actual_trash_keys::{Event, Identity, VerifyingKey87, decode_revoke, leaf_hash};
use actual_trash_messages::{CHUNK_SIZE, DecapsulationKey1024, SigningKey87};
#[path = "../../test-support/client_dir.rs"]
pub mod client_dir;
#[path = "../../test-support/vector.rs"]
pub mod vector;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
    sync::LazyLock,
    time::Duration,
};
use tempfile::{TempDir, tempdir};
use vector::Vector;

const EVENTS: Vector = Vector(include_str!("../../vectors/key-events.txt"));
const KEYS: Vector = Vector(include_str!("../../vectors/keys.txt"));
const VECTORS: Vector = Vector(include_str!("../../vectors/certificates.txt"));
const AUTHORIZATIONS: Vector = Vector(include_str!("../../vectors/authorizations.txt"));
const TLS: Vector = Vector(include_str!("../../vectors/https.txt"));
const CLI: Vector = Vector(include_str!("../../vectors/cli.txt"));
const EMPTY: Vector = Vector(include_str!("../../vectors/sign-0.txt"));
const CONFIG: &str = "store='client.store'
ca='roots.pem'
stale_after_seconds=3600
threshold=3
faults=1
witnesses=['w0.vk','w1.vk','w2.vk','w3.vk']
directories=['https://127.0.0.1:2']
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
    for n in 0..4 {
        fs::write(
            path.join(format!("w{n}.vk")),
            VECTORS.bytes_vec(&format!("w{n}_vk")),
        )
        .unwrap();
    }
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

fn check_warning_on_broken_pipe(root: &Path, args: &[&str]) {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let result = Command::new(env!("CARGO_BIN_EXE_actual-trash"))
        .current_dir(root)
        .args(["--config", "profile/profile.toml"])
        .args(args)
        .stdout(writer)
        .output()
        .unwrap();
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert_eq!(result.status.code(), Some(1), "{args:?} {stderr}");
    assert_eq!(
        stderr.matches("warning: stale witness observation").count(),
        1,
        "{args:?} {stderr}"
    );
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
        CONFIG.replace("threshold=3", "threshold=0"),
        CONFIG.replace("threshold=3", "threshold=2"),
        CONFIG.replace("threshold=3", "threshold=3\nunknown=1"),
        CONFIG.replace("w0.vk", "w1.vk"),
        CONFIG.replace("['https://127.0.0.1:2']", "[]"),
        CONFIG.replace("https://127.0.0.1:2", "https://127.0.0.1:2/"),
        CONFIG.replace("directories=['https://127.0.0.1:2']\n", ""),
        CONFIG.replace("stale_after_seconds=3600", "stale_after_seconds=-1"),
        CONFIG.replace("threshold=3", "threshold=3\nthreshold=1"),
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
    fs::write(&profile, CONFIG.replace(":2'", ":3'")).unwrap();
    cli(root, &["status"], &[], 2);
    fs::write(&profile, CONFIG.replace("threshold=3", "threshold=4")).unwrap();
    cli(root, &["status"], &[], 2);
    fs::write(&profile, CONFIG.replace("faults=1", "faults=0")).unwrap();
    cli(root, &["status"], &[], 2);
    fs::write(
        &profile,
        CONFIG.replace("'w0.vk','w1.vk'", "'w1.vk','w0.vk'"),
    )
    .unwrap();
    cli(root, &["status"], &[], 0);
    fs::write(&profile, CONFIG).unwrap();
    fs::write(root.join("profile/log.vk"), [44; 2592]).unwrap();
    cli(root, &["identity", "generate"], &[], 2);
}

#[test]
fn deployment_keys_cannot_double_as_user_identities() {
    let dir = fixture();
    let root = dir.path();
    let witness = root.join("profile/w0.vk");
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
                .contains("operator keys")
        );
    }
    assert!(cli(root, &["identity", "list"], &[], 0).stdout.is_empty());
    fs::write(&witness, [55; 2592]).unwrap();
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
    let status = cli(root, &["status"], &[], 0);
    assert!(
        String::from_utf8(status.stdout)
            .unwrap()
            .contains("recovery=true")
    );
    assert!(
        cli(root, &["sign", "--from", &id], b"body", 3)
            .stdout
            .is_empty()
    );
    cli(root, &["publish", &id], &[], 3);
    let cert = cli(root, &["revoke", "export", &id], &[], 0).stdout;
    assert!(open(root).revocation(id.parse().unwrap()).is_none());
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
    static LOG: LazyLock<VerifyingKey87> =
        LazyLock::new(|| VerifyingKey87::from_bytes(&VECTORS.bytes("log_vk")));
    static WITNESSES: LazyLock<[VerifyingKey87; 4]> = LazyLock::new(|| {
        std::array::from_fn(|i| VerifyingKey87::from_bytes(&VECTORS.bytes(&format!("w{i}_vk"))))
    });
    Deployment {
        log: (&LOG, "https://127.0.0.1:1"),
        witnesses: WITNESSES.iter().collect(),
        threshold: 3,
        faults: 1,
        directories: vec!["https://127.0.0.1:2"],
    }
}

fn open(root: &Path) -> ClientStore<'static> {
    ClientStore::open(root.join("profile/client.store"), deployment()).unwrap()
}

// Complete recovery against a disposable directory using the independent
// signed fixture at its original clock time. Shut the directory down and
// remove the trust roots before running any Messages commands.
fn published(root: &Path) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let directory = client_dir::Directory::new().await;
            let url = directory.url.as_str();
            let config = CONFIG.replace("https://127.0.0.1:2", url);
            fs::write(root.join("profile/profile.toml"), config).unwrap();
            let deployment = Deployment {
                directories: vec![url],
                ..deployment()
            };
            let network = Network::new(&deployment, &TLS.bytes_vec("ca")).unwrap();
            let mut store =
                ClientStore::create(root.join("profile/client.store"), deployment).unwrap();
            let id = store.import_identity(&KEYS.bytes("mldsa_seed")).unwrap();
            store
                .import_authorizations(id, &AUTHORIZATIONS.bytes_vec("initial"))
                .unwrap();
            assert!(store.owners()[&id].recovery);
            let report = tokio::time::timeout(
                Duration::from_secs(10),
                store.refresh(&network, 0, Selection::Owner(id), || Some(100), |_| {}),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(report.audits[0].status, Status::Verified);
            assert!(!store.owners()[&id].restricted());
            let key = DecapsulationKey1024::from_seed(&KEYS.bytes("kem_seed_0")).unwrap();
            store.import_receiver(id, &key).unwrap();
        });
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
    check_warning_on_broken_pipe(root, &["verify", "--signature", "idx", "-o", "-", "file"]);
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
    cli(root, &["contact", "add", "me", &id], &[], 0);
    let list = || cli(root, &["contact", "list"], &[], 0).stdout;
    assert_eq!(list(), format!("me\t{id}\tready\n").as_bytes());
    assert_eq!(keys(), format!("Current {hash}\n").as_bytes());
    let encrypt = ["encrypt", "--from", &id, "--self"];
    let frame = cli(root, &encrypt, b"message", 0).stdout;
    cli(root, &["discard-key", &id, &hash[..16]], &[], 2);
    cli(root, &["discard-key", &id, KEYS.field("pkh_kem_1")], &[], 3);
    cli(root, &["discard-key", &id, hash], &[], 0);
    assert!(keys().is_empty());
    assert_eq!(list(), format!("me\t{id}\tmissing-receiver\n").as_bytes());
    assert!(
        cli(
            root,
            &["encrypt", "--from", &id, "--to", "me"],
            b"message",
            3
        )
        .stdout
        .is_empty()
    );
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
    let hash = EVENTS.field("initial_leaf");
    assert_eq!(
        cli(root, &["publication", &id, hash], &[], 0).stdout,
        b"authorized=true included=true effective=true current=true confirmed=true\n"
    );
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
    let report = String::from_utf8(result.stderr).unwrap();
    assert!(report.contains("key=Current"));
    assert!(report.contains("warning: stale witness observation"));
    assert!(report.contains("key may have rotated or an identity may have been revoked"));
    fs::write(root.join("message"), &frame).unwrap();
    check_warning_on_broken_pipe(root, &["decrypt", "message"]);
    check_warning_on_broken_pipe(root, &["decrypt", "--range", "1:3", "message"]);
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

#[tokio::test]
async fn remote_recipient_requires_verified_coverage_and_warns_when_it_ages() {
    let dir = fixture();
    let root = dir.path();
    let directory = client_dir::Directory::new().await;
    let config = CONFIG.replace("https://127.0.0.1:2", &directory.url);
    let profile = root.join("profile/profile.toml");
    fs::write(&profile, &config).unwrap();
    let pins = Deployment {
        directories: vec![&directory.url],
        ..deployment()
    };
    let network = Network::new(&pins, &TLS.bytes_vec("ca")).unwrap();
    let mut store = ClientStore::create(root.join("profile/client.store"), pins).unwrap();
    let sender = store.generate_identity().unwrap();
    let recipient = owner().parse().unwrap();
    let report = store
        .refresh(&network, 0, Selection::Owner(sender), || Some(100), |_| {})
        .await
        .unwrap();
    assert_eq!(report.audits[0].status, Status::Verified);
    store.pin_contact("friend", recipient).unwrap();
    let id = sender.to_string();
    let encrypt = ["encrypt", "--from", &id, "--to", "friend"];
    let rejected = cli(root, &encrypt, b"message", 3);
    assert!(rejected.stdout.is_empty());
    assert_eq!(
        String::from_utf8(rejected.stderr).unwrap(),
        format!(
            "actual-trash: contact {recipient} has no verified coverage. Refresh the contact before encrypting\n"
        )
    );
    let opaque = cli(
        root,
        &["--automated", "encrypt", "--from", &id, "--to", "friend"],
        b"message",
        3,
    );
    assert!(opaque.stdout.is_empty());
    assert_eq!(opaque.stderr, b"actual-trash: operation rejected\n");

    for (now, expected) in [
        (100, "verified stale=true"),
        (401, "stale-checkpoint stale=false"),
    ] {
        // On the second pass only the last refresh failed the freshness check.
        if now == 401 {
            fs::write(&profile, config.replace("3600", &i64::MAX.to_string())).unwrap();
        }
        store
            .refresh(&network, 0, Selection::Contacts, || Some(now), |_| {})
            .await
            .unwrap();
        let result = cli(root, &encrypt, b"message", 0);
        assert!(!result.stdout.is_empty());
        let warnings = String::from_utf8(result.stderr).unwrap();
        assert!(
            warnings.contains(&format!("{recipient} freshness={expected}")),
            "{warnings}"
        );
        assert!(
            warnings.contains("key may have rotated or an identity may have been revoked"),
            "{warnings}"
        );
    }
}

#[test]
fn exact_sender_sets_include_untracked_fingerprints_and_can_be_empty() {
    let dir = fixture();
    let root = dir.path();
    published(root);
    let id = owner();
    let sender = SigningKey87::from_seed(&[44; 32]).unwrap();
    let sender_id = Identity::from(sender.verifying_key()).to_string();
    let key = DecapsulationKey1024::from_seed(&KEYS.bytes("kem_seed_0")).unwrap();
    let mut frame = Vec::new();
    actual_trash_messages::encrypt(
        &sender,
        &[(id.parse().unwrap(), key.encapsulation_key())],
        b"body".as_slice(),
        &mut frame,
    )
    .unwrap();
    for (command, expected) in [("decrypt", b"body".as_slice()), ("authenticate", b"4\n")] {
        for denied in [
            &[command][..],
            &[command, "--sender", &id],
            &[command, "--no-senders"],
            &["--automated", command, "--sender", &sender_id],
        ] {
            let output = cli(root, denied, &frame, 3);
            assert!(output.stdout.is_empty());
            if denied[0] == "--automated" {
                assert_eq!(output.stderr, b"actual-trash: operation rejected\n");
            }
        }
        cli(root, &[command, "--sender", &id, "--no-senders"], &[], 2);
        let ok = cli(
            root,
            &[command, "--sender", &id, "--sender", &sender_id],
            &frame,
            0,
        );
        assert_eq!(ok.stdout, expected);
        let report = String::from_utf8(ok.stderr).unwrap();
        assert!(report.contains(&sender_id));
        assert!(report.contains("Unchecked"));
    }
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
    assert!(!String::from_utf8_lossy(&rejected.stderr).contains("signer="));
}

fn generated(root: &Path) -> Identity {
    let generated = cli(root, &["identity", "generate"], &[], 0);
    String::from_utf8(generated.stdout)
        .unwrap()
        .trim_end()
        .parse()
        .unwrap()
}

#[test]
fn failed_submissions_keep_independent_exact_retries() {
    let dir = fixture();
    let root = dir.path();
    cli(root, &["init"], &[], 0);
    let id = generated(root);
    let text = id.to_string();
    assert!(!open(root).owners()[&id].recovery);
    let file = b"signature before first sync";
    let signed = cli(root, &["sign", "--from", &text], file, 0);
    assert!(!signed.stdout.is_empty());
    assert!(
        String::from_utf8(signed.stderr)
            .unwrap()
            .contains("warning")
    );
    assert!(
        cli(root, &["encrypt", "--from", &text, "--self"], file, 3)
            .stdout
            .is_empty()
    );
    let first = cli(root, &["publish", &text], &[], 4);
    let [hash]: [_; 1] = open(root).retry_hashes(id).unwrap().try_into().unwrap();
    let signed = open(root).retry(id, hash).unwrap();
    assert_eq!(leaf_hash(&signed), hash);
    let first_hash = Identity::from(hash).to_string();
    assert!(
        String::from_utf8(first.stderr)
            .unwrap()
            .contains(&first_hash)
    );
    cli(root, &["publish", &text], &[], 4);
    let hashes = open(root).retry_hashes(id).unwrap();
    assert_eq!(hashes.len(), 2);
    assert!(hashes.contains(&hash));
    assert_eq!(open(root).owners()[&id].receiver_keys().count(), 2);
    let status = String::from_utf8(cli(root, &["status"], &[], 0).stdout).unwrap();
    for event_hash in hashes {
        let wire = open(root).retry(id, event_hash).unwrap();
        assert_eq!(leaf_hash(&wire), event_hash);
        let event = Event::parse(&wire).unwrap();
        assert_eq!(event.identity(), id);
        assert_eq!(event.publication().unwrap().0, 0);
        assert!(event.verify().unwrap().encapsulation_key().is_some());
        let value = Identity::from(event_hash).to_string();
        assert!(status.contains(&value));
        cli(root, &["retry", &text, &value], &[], 4);
        assert_eq!(open(root).retry(id, event_hash).unwrap(), wire);
        assert_eq!(
            cli(root, &["publication", &text, &value], &[], 0).stdout,
            b"authorized=true included=false effective=false current=false confirmed=false\n"
        );
    }
    assert_eq!(open(root).retry(id, hash).unwrap(), signed);
    cli(root, &["retry", &text, &first_hash[..12]], &[], 2);
    cli(root, &["retry", &text, &owner()], &[], 3);
    cli(root, &["identity", "recover", &text], &[], 0);
    assert!(open(root).owners()[&id].recovery);
    cli(root, &["retry", &text, &first_hash], &[], 3);
    cli(root, &["publish", &text], &[], 3);
}

#[test]
fn revocation_submission_requires_the_intended_identity() {
    let dir = fixture();
    let root = dir.path();
    cli(root, &["init"], &[], 0);
    let intended = generated(root);
    let other = generated(root);
    let certificate = cli(root, &["revoke", "export", &other.to_string()], &[], 0).stdout;
    cli(root, &["revoke", "submit"], &certificate, 2);
    cli(
        root,
        &["revoke", "submit", &intended.to_string()],
        &certificate,
        3,
    );
    let store = open(root);
    assert!(store.revocation(intended).is_none());
    assert!(store.revocation(other).is_none());
}

#[test]
fn revocation_submission_for_an_untracked_identity_does_not_start_tracking() {
    let dir = fixture();
    let root = dir.path();
    cli(root, &["init"], &[], 0);
    cli(
        root,
        &["revoke", "submit", &owner(), "--without-token"],
        EVENTS.field("revoke_text").as_bytes(),
        4,
    );
    let store = open(root);
    let id = owner().parse().unwrap();
    assert_eq!(
        store.revocation(id),
        Some(EVENTS.bytes_vec("revoke").as_slice())
    );
    assert!(store.contact(id).is_none());
    assert!(!store.owners().contains_key(&id));
}

#[test]
fn submission_activates_before_connecting_and_retains_each_certificate() {
    let dir = fixture();
    let root = dir.path();
    cli(root, &["init"], &[], 0);
    let id = generated(root);
    let text = id.to_string();
    let export = ["revoke", "export", &text];
    let certificate = cli(root, &export, &[], 0).stdout;
    let other = cli(root, &export, &[], 0).stdout;
    assert_ne!(certificate, other);
    assert!(open(root).revocation(id).is_none());
    cli(root, &["revoke", "submit", &text], &certificate, 4);
    let verified = decode_revoke(std::str::from_utf8(&certificate).unwrap()).unwrap();
    assert_eq!(open(root).revocation(id), Some(verified.as_bytes()));
    cli(root, &["revoke", "submit", &text], &other, 4);
    cli(root, &["revoke", "import"], &other, 0);
    assert_eq!(cli(root, &export, &[], 0).stdout, certificate);
    let hashes = String::from_utf8(cli(root, &["revoke", "list", &text], &[], 0).stdout).unwrap();
    assert_eq!(hashes.lines().count(), 2);
    for bytes in [&certificate, &other] {
        let cert = decode_revoke(std::str::from_utf8(bytes).unwrap()).unwrap();
        let hash = Identity::from_bytes(leaf_hash(cert.as_bytes())).to_string();
        assert!(hashes.lines().any(|line| line == hash));
        assert_eq!(
            cli(root, &["revoke", "export", &text, "--hash", &hash], &[], 0).stdout,
            *bytes
        );
        cli(root, &["revoke", "submit", &text, "--hash", &hash], &[], 4);
        cli(
            root,
            &["revoke", "submit", &text, "-", "--hash", &hash],
            bytes,
            2,
        );
        for command in ["export", "submit"] {
            let denied = cli(
                root,
                &["revoke", command, &owner(), "--hash", &hash],
                &[],
                3,
            );
            assert!(denied.stdout.is_empty());
        }
    }
    assert!(
        cli(root, &["sign", "--from", &text], b"data", 3)
            .stdout
            .is_empty()
    );
    cli(root, &["publish", &text], &[], 3);
}

#[test]
fn pin_backup_and_restore_do_not_refresh_contacts() {
    let dir = fixture();
    let root = dir.path();
    cli(root, &["init"], &[], 0);
    cli(root, &["contact", "add", "friend", &owner()], &[], 0);
    let cert = VECTORS.bytes_vec("quorum_12");
    fs::write(root.join("saved"), &cert).unwrap();
    cli(root, &["restore-pin", "saved"], &[], 0);
    let status = String::from_utf8(cli(root, &["status"], &[], 0).stdout).unwrap();
    assert!(status.starts_with("size=12\n"));
    let contact = open(root)
        .contact(owner().parse().unwrap())
        .unwrap()
        .clone();
    assert_eq!(contact.size, None);
    assert_eq!(contact.freshness.observed, None);
    cli(root, &["export-pin", "--output", "restored"], &[], 0);
    assert_eq!(fs::read(root.join("restored")).unwrap(), cert);
    fs::write(root.join("wrong"), VECTORS.bytes_vec("quorum_0")).unwrap();
    cli(root, &["restore-pin", "wrong"], &[], 3);
    assert_eq!(open(root).checkpoint(), Some(cert.as_slice()));
    cli(root, &["sync", "--directory", "1"], &[], 2);
    cli(root, &["sync", "--owner", &owner(), "--contacts"], &[], 2);
    cli(root, &["sync", "--contact", &owner()], &[], 4);
    assert_eq!(open(root).checkpoint(), Some(cert.as_slice()));
}

#[test]
fn pin_reset_requires_actual_loss_and_explicit_consent() {
    let dir = fixture();
    let root = dir.path();
    cli(root, &["init"], &[], 0);
    let cert = VECTORS.bytes_vec("quorum_12");
    cli(root, &["restore-pin", "-"], &cert, 0);
    cli(root, &["reset-pin", "--accept-loss"], &[], 2);
    assert_eq!(open(root).checkpoint(), Some(cert.as_slice()));

    // A restored certificate has no cached frontier. Damage only the
    // certificate, keeping the durable highest observed size intact.
    let profile = root.join("profile/client.store/profile");
    let mut bytes = fs::read(&profile).unwrap();
    assert!(bytes.ends_with(&cert));
    bytes.pop();
    fs::write(&profile, &bytes).unwrap();
    assert!(open(root).checkpoint().is_none());
    let denied = cli(root, &["reset-pin"], &[], 2);
    assert!(
        String::from_utf8(denied.stderr)
            .unwrap()
            .contains(ClientStore::PIN_RESET_WARNING)
    );
    assert_eq!(fs::read(&profile).unwrap(), bytes);
    let reset = cli(root, &["reset-pin", "--accept-loss"], &[], 0);
    assert!(
        String::from_utf8(reset.stderr)
            .unwrap()
            .contains(ClientStore::PIN_RESET_WARNING)
    );
    cli(
        root,
        &["restore-pin", "-"],
        &VECTORS.bytes_vec("quorum_0"),
        3,
    );
    cli(root, &["restore-pin", "-"], &cert, 0);
    assert_eq!(open(root).checkpoint(), Some(cert.as_slice()));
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
    let bytes = AUTHORIZATIONS.bytes_vec("both");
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

// Simulate just the signer reference in a new, unpinned profile.
// Production enrollment never accepts an arbitrary CryptoKit representation.
fn enclave_fixture(path: &Path, vk: &VerifyingKey87) {
    use verified_garbage::hashes::sha512::Sha512;
    let path = path.join("profile");
    let mut profile = fs::read(&path).unwrap();
    assert_eq!(&profile[..5], b"ATTC\x01");
    let length = 5 + 64 + 16;
    let payload_len = u64::from_be_bytes(profile[length..length + 8].try_into().unwrap());
    let expected = profile.split_off(profile.len() - 64);
    assert_eq!(expected, Sha512::digest(&profile));
    let token = [&[2][..], vk.as_bytes(), &1234u32.to_be_bytes(), &[0x9c]].concat();
    let at = profile
        .windows(token.len())
        .position(|w| w == token)
        .unwrap();
    let data = b"private test reference";
    let enclave = [
        &[3][..],
        vk.as_bytes(),
        &(data.len() as u64).to_be_bytes(),
        data,
    ]
    .concat();
    let updated = payload_len + (enclave.len() - token.len()) as u64;
    profile[length..length + 8].copy_from_slice(&updated.to_be_bytes());
    profile.splice(at..at + token.len(), enclave);
    profile.extend(Sha512::digest(&profile));
    fs::write(path, profile).unwrap();
}

#[test]
fn hardware_identities_without_an_interactive_device() {
    use actual_trash_messages::sign;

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
        let id = store
            .register_generated_yubikey(&signing, 1234, 0x9c)
            .unwrap();
        if !token {
            drop(store);
            enclave_fixture(&path, signing.verifying_key());
            store = open(root);
        }
        let pending = store
            .prepare_publish(&signing, Publication::Rotate)
            .unwrap();
        let event = Event::parse(&pending).unwrap();
        assert_eq!(event.identity(), id);
        assert!(event.verify().unwrap().encapsulation_key().is_some());
        drop(store);

        let text = id.to_string();
        let list = cli(root, &["identity", "list"], &[], 0);
        let hash = Identity::from(leaf_hash(&pending)).to_string();
        let list = String::from_utf8(list.stdout).unwrap();
        assert!(list.starts_with(&format!("{text} state=unregistered pending=true retention=2 alerts=0 audit-incomplete=false recovery=false ")));
        assert!(list.contains(&format!(
            " signer={description}\nretry {text} hash={hash}\n"
        )));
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
            &["--automated", "publish", &text],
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
        cli(root, &["--automated", "retry", &text, &hash], &[], 4);
        let store = open(root);
        assert_eq!(store.retry(id, leaf_hash(&pending)).unwrap(), pending);
        assert_eq!(store.owners()[&id].receiver_keys().count(), 1);
    }
}
