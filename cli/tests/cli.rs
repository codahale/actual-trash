use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
    thread,
};

#[path = "../../tests/support/layout.rs"]
mod layout;
#[path = "cli/properties.rs"]
mod properties;

const FAST_ARGON2: [&str; 6] = ["--memory-kib", "32768", "--iterations", "2", "--lanes", "1"];

fn run(dir: &Path, args: &[&str], stdin: &[u8], success: bool) -> Output {
    run_with_env(dir, &[], args, stdin, success)
}

fn run_with_env(
    dir: &Path,
    envs: &[(&str, &str)],
    args: &[&str],
    stdin: &[u8],
    success: bool,
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_actual-trash"));
    cmd.current_dir(dir)
        .env_remove("ACTUAL_TRASH_DATA_DIR")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let mut pipe = child.stdin.take().unwrap();
    let result = thread::scope(|s| {
        s.spawn(move || match pipe.write_all(stdin) {
            Ok(()) => {}
            Err(e) if !success && e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(e) => panic!("failed writing test stdin: {e}"),
        });
        child.wait_with_output().unwrap()
    });
    assert_eq!(
        result.status.success(),
        success,
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn keypair_dir() -> (tempfile::TempDir, String) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("pw"), "pw\n").unwrap();
    let mut args = vec![
        "--data-dir",
        "data",
        "keygen",
        "alice",
        "--passphrase-file",
        "pw",
    ];
    args.extend_from_slice(&FAST_ARGON2);
    let out = run(dir, &args, b"", true);
    let hex = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    assert_eq!(hex.len(), 128);
    (tmp, hex)
}

fn encrypt(dir: &Path, body: &[u8]) {
    run(
        dir,
        &[
            "--data-dir",
            "data",
            "encrypt",
            "--to-self",
            "--passphrase-file",
            "pw",
            "-o",
            "message",
        ],
        body,
        true,
    );
}

#[test]
fn subcommand_help_includes_examples_and_stream_defaults() {
    let tmp = tempfile::tempdir().unwrap();
    for command in [
        "keygen", "export", "import", "nickname", "default", "encrypt", "decrypt", "sign", "verify",
    ] {
        let output = run(tmp.path(), &[command, "--help"], b"", true);
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(
            help.contains(&format!("Example\n  actual-trash {command} ")),
            "{help}"
        );
        if command == "verify" {
            assert!(help.contains("Cannot write to stdout"), "{help}");
        } else if matches!(command, "export" | "encrypt" | "decrypt" | "sign") {
            assert!(help.contains("stdout"), "{help}");
        }
        if matches!(
            command,
            "import" | "encrypt" | "decrypt" | "sign" | "verify"
        ) {
            assert!(help.contains("stdin"), "{help}");
        }
    }
}

#[test]
fn keygen_stores_argon2_costs_and_rejects_changes_on_existing_keyring() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("pw"), "password").unwrap();

    for (sub, flags, expected) in [
        ("d1", &[][..], (65_536u32, 3u32, 4u32)),
        ("d2", &["--memory-kib", "32768"], (32_768, 3, 4)),
        (
            "d3",
            &["--memory-kib", "32768", "--iterations", "2", "--lanes", "2"],
            (32_768, 2, 2),
        ),
    ] {
        let mut args = vec![
            "--data-dir",
            sub,
            "keygen",
            "alice",
            "--passphrase-file",
            "pw",
        ];
        args.extend_from_slice(flags);
        let out = run(dir, &args, b"", true);
        let hex = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        assert_eq!(hex.len(), 128);

        let raw = fs::read(dir.join(sub).join("secret.db.enc")).unwrap();
        assert_eq!(&raw[0..7], b"ATSKDB\x01");
        let m = u32::from_be_bytes(raw[7..11].try_into().unwrap());
        let t = u32::from_be_bytes(raw[11..15].try_into().unwrap());
        let p = u32::from_be_bytes(raw[15..19].try_into().unwrap());
        assert_eq!((m, t, p), expected);

        let exported = run(
            dir,
            &["--data-dir", sub, "export", "--passphrase-file", "pw"],
            b"",
            true,
        );
        let decoded = actual_trash::PublicKeySet::decode(&exported.stdout).unwrap();
        assert_eq!(decoded.kem_keys().len(), 1);
    }

    // Passing custom Argon2id flags when secret.db.enc already exists fails.
    let err = run(
        dir,
        &[
            "--data-dir",
            "d3",
            "keygen",
            "second",
            "--memory-kib",
            "32768",
            "--passphrase-file",
            "pw",
        ],
        b"",
        false,
    );
    assert!(
        String::from_utf8_lossy(&err.stderr).contains("Argon2id parameters can only be set"),
        "{}",
        String::from_utf8_lossy(&err.stderr)
    );
}

#[test]
fn keygen_rejects_invalid_costs_before_reading_passphrase() {
    let tmp = tempfile::tempdir().unwrap();
    for (flag, value) in [
        ("--memory-kib", "32767"),
        ("--memory-kib", "524289"),
        ("--iterations", "1"),
        ("--iterations", "9"),
        ("--lanes", "0"),
        ("--lanes", "17"),
    ] {
        let bad = run(
            tmp.path(),
            &[
                "--data-dir",
                "data",
                "keygen",
                flag,
                value,
                "--passphrase-file",
                "missing",
            ],
            b"",
            false,
        );
        assert!(
            String::from_utf8_lossy(&bad.stderr).contains("Argon2id"),
            "{flag} {value}"
        );
        assert!(!tmp.path().join("data").exists());
    }
}

fn keygen_fast(
    dir: &Path,
    data_dir: &str,
    pw_file: &str,
    nicknames: &[&str],
    first: bool,
) -> String {
    let mut args = vec!["--data-dir", data_dir, "keygen"];
    args.extend_from_slice(nicknames);
    args.extend_from_slice(&["--passphrase-file", pw_file]);
    if first {
        args.extend_from_slice(&FAST_ARGON2);
    }
    String::from_utf8(run(dir, &args, b"", true).stdout)
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
fn passphrase_raw_utf8_and_default_export() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("pw-a"), "café\r\n").unwrap();

    // Alice generates her default identity with two nicknames.
    keygen_fast(dir, "alice-dir", "pw-a", &["alice", "primary"], true);

    // Raw UTF-8: NFD passphrase does not unlock NFC secret keyring.
    let nfd = run(
        dir,
        &[
            "--data-dir",
            "alice-dir",
            "export",
            "--passphrase-file",
            "-",
        ],
        "cafe\u{301}".as_bytes(),
        false,
    );
    assert!(nfd.stdout.is_empty());

    // NFC passphrase unlocks and exports Alice's public key via default identity (no -i).
    run(
        dir,
        &[
            "--data-dir",
            "alice-dir",
            "export",
            "--passphrase-file",
            "-",
            "-o",
            "alice.pub",
        ],
        "café".as_bytes(),
        true,
    );
    assert!(dir.join("alice.pub").is_file());

    let list_one = String::from_utf8(
        run(
            dir,
            &[
                "--data-dir",
                "alice-dir",
                "nickname",
                "list",
                "alice",
                "--passphrase-file",
                "pw-a",
            ],
            b"",
            true,
        )
        .stdout,
    )
    .unwrap();
    assert_eq!(list_one, "alice\nprimary\n");
}

#[test]
fn default_identity_and_nickname_management() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("pw-b"), "bob-secret\n").unwrap();

    // Bob generates two identities (first is default, second is unnamed).
    let bob1_hex = keygen_fast(dir, "bob-dir", "pw-b", &["bob"], true);
    let bob2_hex = keygen_fast(dir, "bob-dir", "pw-b", &[], false);

    // Default in Bob's keyring is still bob1.
    let cur_default = String::from_utf8(
        run(
            dir,
            &[
                "--data-dir",
                "bob-dir",
                "default",
                "--passphrase-file",
                "pw-b",
            ],
            b"",
            true,
        )
        .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    assert_eq!(cur_default, bob1_hex);

    // Bob adds nickname `bob-alt` to bob2 (via hex vk) and switches default independently.
    run(
        dir,
        &[
            "--data-dir",
            "bob-dir",
            "nickname",
            "add",
            &bob2_hex,
            "bob-alt",
            "--passphrase-file",
            "pw-b",
        ],
        b"",
        true,
    );
    run(
        dir,
        &[
            "--data-dir",
            "bob-dir",
            "default",
            "bob-alt",
            "--passphrase-file",
            "pw-b",
        ],
        b"",
        true,
    );
    let new_default = String::from_utf8(
        run(
            dir,
            &[
                "--data-dir",
                "bob-dir",
                "default",
                "--passphrase-file",
                "pw-b",
            ],
            b"",
            true,
        )
        .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    assert_eq!(new_default, bob2_hex);

    // Removing the nickname does NOT affect default_identity.
    run(
        dir,
        &[
            "--data-dir",
            "bob-dir",
            "nickname",
            "remove",
            "bob-alt",
            "--passphrase-file",
            "pw-b",
        ],
        b"",
        true,
    );
    let still_default = String::from_utf8(
        run(
            dir,
            &[
                "--data-dir",
                "bob-dir",
                "default",
                "--passphrase-file",
                "pw-b",
            ],
            b"",
            true,
        )
        .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    assert_eq!(still_default, bob2_hex);

    // Import an external public key with nickname `alice` and verify uniqueness
    // across secret and public identities plus raw UTF-8 case sensitivity.
    let alice_sk = actual_trash::SecretKey::from_slh_seed(&[0x33u8; 96]);
    let alice_pub = alice_sk.public_key_set().unwrap().encode();
    let alice_hex: String = alice_sk
        .identity()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    fs::write(dir.join("alice.pub"), alice_pub).unwrap();
    run(
        dir,
        &[
            "--data-dir",
            "bob-dir",
            "import",
            "--nickname",
            "alice",
            "--passphrase-file",
            "pw-b",
            "alice.pub",
        ],
        b"",
        true,
    );

    run(
        dir,
        &[
            "--data-dir",
            "bob-dir",
            "nickname",
            "add",
            &bob2_hex,
            "alice",
            "--passphrase-file",
            "pw-b",
        ],
        b"",
        false,
    );
    run(
        dir,
        &[
            "--data-dir",
            "bob-dir",
            "nickname",
            "add",
            &bob2_hex,
            "Alice",
            "--passphrase-file",
            "pw-b",
        ],
        b"",
        true,
    );
    let list_all = String::from_utf8(
        run(
            dir,
            &[
                "--data-dir",
                "bob-dir",
                "nickname",
                "list",
                "--passphrase-file",
                "pw-b",
            ],
            b"",
            true,
        )
        .stdout,
    )
    .unwrap();
    assert!(list_all.contains(&format!("Alice\t{bob2_hex}\n")));
    assert!(list_all.contains(&format!("alice\t{alice_hex}\n")));
    assert!(list_all.contains(&format!("bob\t{bob1_hex}\n")));
}

#[test]
fn encrypt_and_decrypt_auto_selects_non_default_recipient_and_sender() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("pw-a"), "alice-secret\n").unwrap();
    fs::write(dir.join("pw-b"), "bob-secret\n").unwrap();

    keygen_fast(dir, "alice-dir", "pw-a", &["alice"], true);
    run(
        dir,
        &[
            "--data-dir",
            "alice-dir",
            "export",
            "--passphrase-file",
            "pw-a",
            "-o",
            "alice.pub",
        ],
        b"",
        true,
    );

    keygen_fast(dir, "bob-dir", "pw-b", &["bob"], true);
    let bob2_hex = keygen_fast(dir, "bob-dir", "pw-b", &[], false);
    run(
        dir,
        &[
            "--data-dir",
            "bob-dir",
            "export",
            "-i",
            &bob2_hex,
            "--passphrase-file",
            "pw-b",
            "-o",
            "bob2.pub",
        ],
        b"",
        true,
    );

    run(
        dir,
        &[
            "--data-dir",
            "alice-dir",
            "import",
            "--nickname",
            "bob2",
            "--passphrase-file",
            "pw-a",
            "bob2.pub",
        ],
        b"",
        true,
    );
    run(
        dir,
        &[
            "--data-dir",
            "bob-dir",
            "import",
            "--nickname",
            "alice",
            "--passphrase-file",
            "pw-b",
            "alice.pub",
        ],
        b"",
        true,
    );

    // Alice encrypts to bob2 using her default identity (no -i).
    let body = b"contents\0\xff\n";
    run(
        dir,
        &[
            "--data-dir",
            "alice-dir",
            "encrypt",
            "-r",
            "bob2",
            "--to-self",
            "--passphrase-file",
            "pw-a",
            "-o",
            "message",
        ],
        body,
        true,
    );

    // Bob decrypts with NO -i and NO -s: tries default (bob1), then bob2 (matches!),
    // and auto-detects sender `alice` from public.db.
    let recovered = run(
        dir,
        &[
            "--data-dir",
            "bob-dir",
            "decrypt",
            "--passphrase-file",
            "pw-b",
            "-o",
            "-",
            "message",
        ],
        b"",
        true,
    );
    assert_eq!(recovered.stdout, body);
    assert_eq!(
        String::from_utf8(recovered.stderr).unwrap(),
        format!("Verified message from alice for {bob2_hex}\n")
    );
}

#[test]
fn import_merges_additional_kem_keys_and_verify_needs_no_secret_keyring() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let now = now_unix();

    // Create two .pub files for the same peer identity with distinct ML-KEM keys.
    let mut peer_v1 = actual_trash::SecretKey::from_slh_seed(&[42u8; 96]);
    peer_v1
        .add_kem_seed(&[1u8; 64], now.saturating_sub(60), now + 3600)
        .unwrap();
    let mut peer_v2 = actual_trash::SecretKey::from_slh_seed(&[42u8; 96]);
    peer_v2
        .add_kem_seed(&[2u8; 64], now.saturating_sub(60), now + 7200)
        .unwrap();
    let peer_hex = {
        let mut s = String::new();
        for b in peer_v1.identity().as_bytes() {
            s.push_str(&format!("{b:02x}"));
        }
        s
    };

    fs::write(
        dir.join("peer1.pub"),
        peer_v1.public_key_set().unwrap().encode(),
    )
    .unwrap();
    fs::write(
        dir.join("peer2.pub"),
        peer_v2.public_key_set().unwrap().encode(),
    )
    .unwrap();

    // Import into a verifier-only data dir WITHOUT ever creating secret.db.enc!
    run(
        dir,
        &["--data-dir", "pub-only", "import", "peer1.pub"],
        b"",
        true,
    );
    assert!(!dir.join("pub-only").join("secret.db.enc").exists());

    let msg = b"hello signed";
    fs::write(dir.join("doc.txt"), msg).unwrap();
    let sig = peer_v1.sign(msg.as_slice()).unwrap();
    fs::write(dir.join("doc.sig"), sig.as_slice()).unwrap();

    // Verify with NO -s and NO secret.db.enc (no passphrase!).
    let verified = run(
        dir,
        &[
            "--data-dir",
            "pub-only",
            "verify",
            "-S",
            "doc.sig",
            "doc.txt",
        ],
        b"",
        true,
    );
    assert_eq!(
        String::from_utf8(verified.stderr).unwrap(),
        format!("Verified signature with {peer_hex}\n")
    );

    // Verify with explicit uppercase hex -s also needs no secret.db.enc.
    let upper = peer_hex.to_ascii_uppercase();
    run(
        dir,
        &[
            "--data-dir",
            "pub-only",
            "verify",
            "-s",
            &upper,
            "-S",
            "doc.sig",
            "doc.txt",
        ],
        b"",
        true,
    );

    // Now test merging additional KEM keys on sender side.
    fs::write(dir.join("pw"), "pw").unwrap();
    let mut kg = vec![
        "--data-dir",
        "sender",
        "keygen",
        "sender",
        "--passphrase-file",
        "pw",
    ];
    kg.extend_from_slice(&FAST_ARGON2);
    run(dir, &kg, b"", true);

    run(
        dir,
        &[
            "--data-dir",
            "sender",
            "import",
            "--nickname",
            "peer",
            "--passphrase-file",
            "pw",
            "peer1.pub",
        ],
        b"",
        true,
    );
    let update = run(
        dir,
        &["--data-dir", "sender", "import", "peer2.pub"],
        b"",
        true,
    );
    assert!(
        String::from_utf8_lossy(&update.stderr).contains("+1 KEM"),
        "{}",
        String::from_utf8_lossy(&update.stderr)
    );

    // Encrypting to `peer` now addresses BOTH active KEM keys, so both peer_v1 and peer_v2 decrypt!
    let ct = run(
        dir,
        &[
            "--data-dir",
            "sender",
            "encrypt",
            "-r",
            "peer",
            "--passphrase-file",
            "pw",
            "-o",
            "-",
        ],
        b"dual kem",
        true,
    )
    .stdout;

    let sender_pub = run(
        dir,
        &["--data-dir", "sender", "export", "--passphrase-file", "pw"],
        b"",
        true,
    )
    .stdout;
    let sender_id = actual_trash::PublicKeySet::decode(&sender_pub)
        .unwrap()
        .identity();

    let mut out1 = Vec::new();
    actual_trash::decrypt(&[peer_v1], &[sender_id], ct.as_slice(), &mut out1).unwrap();
    assert_eq!(out1, b"dual kem");

    let mut out2 = Vec::new();
    actual_trash::decrypt(&[peer_v2], &[sender_id], ct.as_slice(), &mut out2).unwrap();
    assert_eq!(out2, b"dual kem");
}

#[test]
fn env_var_data_dir_and_encrypt_stdout_streaming() {
    let (tmp, _hex) = keypair_dir();
    let dir = tmp.path();
    let data_path = dir.join("data").to_string_lossy().into_owned();

    // Encrypt requires -o.
    let missing = run_with_env(
        dir,
        &[("ACTUAL_TRASH_DATA_DIR", &data_path)],
        &["encrypt", "--to-self", "--passphrase-file", "pw"],
        b"",
        false,
    );
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--output <FILE>"));

    let body = b"pipe-to-pipe";
    let enc = run_with_env(
        dir,
        &[("ACTUAL_TRASH_DATA_DIR", &data_path)],
        &["encrypt", "--to-self", "--passphrase-file", "pw", "-o", "-"],
        body,
        true,
    );
    assert!(enc.stderr.is_empty());

    let dec = run_with_env(
        dir,
        &[("ACTUAL_TRASH_DATA_DIR", &data_path)],
        &["decrypt", "--passphrase-file", "pw", "-o", "-"],
        &enc.stdout,
        true,
    );
    assert_eq!(dec.stdout, body);
    assert_eq!(dec.stderr, b"Verified message from alice for alice\n");
}

#[test]
fn decrypt_check_quiet_and_rejected_message_produce_no_output() {
    let (tmp, _hex) = keypair_dir();
    let dir = tmp.path();
    encrypt(dir, b"12345");

    let checked = run(
        dir,
        &[
            "--data-dir",
            "data",
            "decrypt",
            "--check",
            "--passphrase-file",
            "pw",
            "message",
        ],
        b"",
        true,
    );
    assert!(checked.stdout.is_empty());
    assert_eq!(
        checked.stderr,
        b"Verified message from alice for alice\nOriginal file size: 5 bytes\n"
    );

    let quiet = run(
        dir,
        &[
            "--data-dir",
            "data",
            "decrypt",
            "--check",
            "-q",
            "--passphrase-file",
            "pw",
            "message",
        ],
        b"",
        true,
    );
    assert!(quiet.stdout.is_empty());
    assert!(quiet.stderr.is_empty());

    // Tamper with ciphertext and verify rejection produces no output or file.
    let mut bad = fs::read(dir.join("message")).unwrap();
    *bad.last_mut().unwrap() ^= 1;
    fs::write(dir.join("bad.at"), &bad).unwrap();
    let rejected = run(
        dir,
        &[
            "--data-dir",
            "data",
            "decrypt",
            "-q",
            "--passphrase-file",
            "pw",
            "-o",
            "out",
            "bad.at",
        ],
        b"",
        false,
    );
    assert!(rejected.stdout.is_empty());
    assert!(!dir.join("out").exists());
}

#[test]
fn encrypt_rejects_expired_and_signing_only_public_keys_while_verify_accepts_them() {
    let (tmp, _hex) = keypair_dir();
    let dir = tmp.path();
    let now = now_unix();

    let signing_only = actual_trash::SecretKey::from_slh_seed(&[88u8; 96]);
    let mut expired = actual_trash::SecretKey::from_slh_seed(&[99u8; 96]);
    expired
        .add_kem_seed(
            &[99u8; 64],
            now.saturating_sub(7200),
            now.saturating_sub(60),
        )
        .unwrap();

    fs::write(
        dir.join("signonly.pub"),
        signing_only.public_key_set().unwrap().encode(),
    )
    .unwrap();
    fs::write(
        dir.join("expired.pub"),
        expired.public_key_set().unwrap().encode(),
    )
    .unwrap();

    run(
        dir,
        &[
            "--data-dir",
            "data",
            "import",
            "--nickname",
            "signonly",
            "--passphrase-file",
            "pw",
            "signonly.pub",
        ],
        b"",
        true,
    );
    run(
        dir,
        &[
            "--data-dir",
            "data",
            "import",
            "--nickname",
            "expired",
            "--passphrase-file",
            "pw",
            "expired.pub",
        ],
        b"",
        true,
    );

    for target in ["signonly", "expired"] {
        let fail = run(
            dir,
            &[
                "--data-dir",
                "data",
                "encrypt",
                "-r",
                target,
                "--passphrase-file",
                "pw",
                "-o",
                "out.at",
            ],
            b"hi",
            false,
        );
        assert!(
            String::from_utf8_lossy(&fail.stderr).contains("no active encryption keys"),
            "{target}: {}",
            String::from_utf8_lossy(&fail.stderr)
        );
        assert!(!dir.join("out.at").exists());
    }

    // Both keys still verify detached signatures (both by nickname and auto-detected).
    fs::write(dir.join("body"), b"release").unwrap();
    fs::write(
        dir.join("signonly.sig"),
        signing_only.sign(b"release".as_slice()).unwrap().as_slice(),
    )
    .unwrap();
    fs::write(
        dir.join("expired.sig"),
        expired.sign(b"release".as_slice()).unwrap().as_slice(),
    )
    .unwrap();

    let v1 = run(
        dir,
        &[
            "--data-dir",
            "data",
            "verify",
            "-s",
            "signonly",
            "--passphrase-file",
            "pw",
            "-S",
            "signonly.sig",
            "body",
        ],
        b"",
        true,
    );
    assert_eq!(v1.stderr, b"Verified signature with signonly\n");

    let v2 = run(
        dir,
        &["--data-dir", "data", "verify", "-S", "expired.sig", "body"],
        b"",
        true,
    );
    assert!(String::from_utf8_lossy(&v2.stderr).starts_with("Verified signature with "));
}

#[test]
fn missing_body_and_stdin_conflicts_fail_before_passphrase() {
    let (tmp, _hex) = keypair_dir();
    let dir = tmp.path();

    let missing = run(
        dir,
        &[
            "--data-dir",
            "data",
            "encrypt",
            "--to-self",
            "--passphrase-file",
            "no-such-pw",
            "-o",
            "out.at",
            "no-such-body",
        ],
        b"",
        false,
    );
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("no-such-body"),
        "{}",
        String::from_utf8_lossy(&missing.stderr)
    );

    let conflict = run(
        dir,
        &[
            "--data-dir",
            "data",
            "sign",
            "--passphrase-file",
            "-",
            "-o",
            "out.sig",
            "-",
        ],
        b"",
        false,
    );
    assert!(
        String::from_utf8_lossy(&conflict.stderr).contains("only one input can use stdin"),
        "{}",
        String::from_utf8_lossy(&conflict.stderr)
    );
}

#[test]
fn encrypt_padding_and_max_recipients_options() {
    let (tmp, _hex) = keypair_dir();
    let dir = tmp.path();
    let body = b"padded";

    run(
        dir,
        &[
            "--data-dir",
            "data",
            "encrypt",
            "--to-self",
            "--pad",
            "none",
            "--pad-recipients",
            "3",
            "--passphrase-file",
            "pw",
            "-o",
            "msg.at",
        ],
        body,
        true,
    );
    let msg_len = fs::metadata(dir.join("msg.at")).unwrap().len();
    assert_eq!(msg_len, layout::header_len(4) as u64 + body.len() as u64);

    // Rejects when --max-recipients < s (4).
    run(
        dir,
        &[
            "--data-dir",
            "data",
            "decrypt",
            "--check",
            "--max-recipients",
            "3",
            "--passphrase-file",
            "pw",
            "msg.at",
        ],
        b"",
        false,
    );
    // Accepts at --max-recipients 4.
    run(
        dir,
        &[
            "--data-dir",
            "data",
            "decrypt",
            "--check",
            "--max-recipients",
            "4",
            "--passphrase-file",
            "pw",
            "msg.at",
        ],
        b"",
        true,
    );
}

#[test]
fn passphrase_file_raw_utf8_and_limits() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();

    let max_pw = "a".repeat(actual_trash::keyring::MAX_PASSPHRASE_LEN);
    fs::write(dir.join("pw-max"), format!("{max_pw}\r\n")).unwrap();
    let mut args = vec![
        "--data-dir",
        "data",
        "keygen",
        "alice",
        "--passphrase-file",
        "pw-max",
    ];
    args.extend_from_slice(&FAST_ARGON2);
    run(dir, &args, b"", true);

    run(
        dir,
        &["--data-dir", "data", "default", "--passphrase-file", "-"],
        max_pw.as_bytes(),
        true,
    );

    for bad in [
        &[][..],
        b"\xef\xbb\xbfpw",
        b"\xff",
        &"a".repeat(4097).into_bytes(),
    ] {
        run(
            dir,
            &["--data-dir", "bad-data", "keygen", "--passphrase-file", "-"],
            bad,
            false,
        );
        assert!(!dir.join("bad-data").join("secret.db.enc").exists());
    }
}

#[cfg(unix)]
#[test]
fn data_dir_and_secret_keyring_use_owner_only_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let (tmp, _hex) = keypair_dir();
    let data = tmp.path().join("data");
    let dir_mode = fs::metadata(&data).unwrap().permissions().mode() & 0o777;
    let secret_mode = fs::metadata(data.join("secret.db.enc"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(secret_mode, 0o600);
}

#[test]
fn corrupt_public_keyring_errors_propagate_on_decrypt_and_nickname_add() {
    let (tmp, alice_hex) = keypair_dir();
    let dir = tmp.path();
    encrypt(dir, b"hello");

    fs::write(dir.join("data").join("public.db"), b"not a sqlite database").unwrap();

    let dec = run(
        dir,
        &[
            "--data-dir",
            "data",
            "decrypt",
            "--check",
            "-s",
            &alice_hex,
            "--passphrase-file",
            "pw",
            "message",
        ],
        b"",
        false,
    );
    let dec_err = String::from_utf8_lossy(&dec.stderr);
    assert!(
        !dec_err.contains("is not in the keyring"),
        "expected database error, got: {dec_err}"
    );

    let nick = run(
        dir,
        &[
            "--data-dir",
            "data",
            "nickname",
            "add",
            &alice_hex,
            "alias",
            "--passphrase-file",
            "pw",
        ],
        b"",
        false,
    );
    let nick_err = String::from_utf8_lossy(&nick.stderr);
    assert!(
        !nick_err.contains("is not in the keyring"),
        "expected database error, got: {nick_err}"
    );
}

#[test]
fn verify_checks_inputs_before_unlocking_and_nickname_ops_do_not_create_secret_keyring() {
    let (tmp, alice_hex) = keypair_dir();
    let dir = tmp.path();

    // Missing signature/body must fail BEFORE reading passphrase on `verify -s <nickname>`.
    let missing_sig = run(
        dir,
        &[
            "--data-dir",
            "data",
            "verify",
            "-s",
            "alice",
            "-S",
            "no-such-sig",
            "--passphrase-file",
            "no-such-passphrase",
            "no-such-body",
        ],
        b"",
        false,
    );
    let missing_err = String::from_utf8_lossy(&missing_sig.stderr);
    assert!(missing_err.contains("no-such-sig"), "{missing_err}");

    // Non-seekable range input on `verify -s <nickname>` must fail BEFORE reading passphrase.
    fs::write(dir.join("dummy.sig"), b"x").unwrap();
    let nonseek = run(
        dir,
        &[
            "--data-dir",
            "data",
            "verify",
            "-s",
            "alice",
            "-S",
            "dummy.sig",
            "--offset",
            "0",
            "--passphrase-file",
            "no-such-passphrase",
            "-",
        ],
        b"piped",
        false,
    );
    let nonseek_err = String::from_utf8_lossy(&nonseek.stderr);
    assert!(nonseek_err.contains("seekable"), "{nonseek_err}");

    // Export alice's .pub to test `import --nickname` and `nickname add` on a fresh data dir.
    let alice_pub = run(
        dir,
        &["--data-dir", "data", "export", "--passphrase-file", "pw"],
        b"",
        true,
    )
    .stdout;
    fs::write(dir.join("alice.pub"), &alice_pub).unwrap();

    // `import --nickname` on a fresh dir must fail without creating secret.db.enc or public.db.
    let imp = run(
        dir,
        &[
            "--data-dir",
            "fresh",
            "import",
            "--nickname",
            "alice",
            "--passphrase-file",
            "pw",
            "alice.pub",
        ],
        b"",
        false,
    );
    assert!(
        String::from_utf8_lossy(&imp.stderr).contains("actual-trash keygen"),
        "{}",
        String::from_utf8_lossy(&imp.stderr)
    );
    assert!(!dir.join("fresh").exists());

    // `nickname add` on a fresh dir must fail without creating secret.db.enc or the dir.
    let nick_add = run(
        dir,
        &[
            "--data-dir",
            "fresh",
            "nickname",
            "add",
            &alice_hex,
            "alice",
            "--passphrase-file",
            "pw",
        ],
        b"",
        false,
    );
    assert!(
        String::from_utf8_lossy(&nick_add.stderr).contains("actual-trash keygen"),
        "{}",
        String::from_utf8_lossy(&nick_add.stderr)
    );
    assert!(!dir.join("fresh").exists());

    // Custom Argon2id parameters still work on the subsequent first `keygen` in `fresh`.
    let mut kg_args = vec![
        "--data-dir",
        "fresh",
        "keygen",
        "me",
        "--passphrase-file",
        "pw",
    ];
    kg_args.extend_from_slice(&FAST_ARGON2);
    run(dir, &kg_args, b"", true);

    // `import --nickname` with an already-used nickname must NOT mutate `public.db`.
    let dup = run(
        dir,
        &[
            "--data-dir",
            "fresh",
            "import",
            "--nickname",
            "me",
            "--passphrase-file",
            "pw",
            "alice.pub",
        ],
        b"",
        false,
    );
    assert!(
        String::from_utf8_lossy(&dup.stderr).contains("already in use"),
        "{}",
        String::from_utf8_lossy(&dup.stderr)
    );
    // `alice` should NOT have been added to `fresh/public.db`.
    let verify_unimported = run(
        dir,
        &[
            "--data-dir",
            "fresh",
            "verify",
            "-s",
            &alice_hex,
            "-S",
            "dummy.sig",
            "dummy.sig",
        ],
        b"",
        false,
    );
    assert!(
        String::from_utf8_lossy(&verify_unimported.stderr).contains("not in the keyring"),
        "{}",
        String::from_utf8_lossy(&verify_unimported.stderr)
    );

    // Keyring filesystem errors include the offending path (e.g. --data-dir pointing to a file).
    let file_as_dir = dir.join("not-a-dir");
    fs::write(&file_as_dir, b"file").unwrap();
    let bad_dir = run(
        dir,
        &[
            "--data-dir",
            "not-a-dir",
            "keygen",
            "--passphrase-file",
            "pw",
        ],
        b"",
        false,
    );
    let bad_dir_err = String::from_utf8_lossy(&bad_dir.stderr);
    assert!(bad_dir_err.contains("not-a-dir"), "{bad_dir_err}");
}

#[test]
fn sign_requires_output_unused_passphrase_rejected_encrypt_checks_public_db_and_import_warns() {
    let (tmp, alice_hex) = keypair_dir();
    let dir = tmp.path();
    let now = now_unix();
    fs::write(dir.join("body"), b"hello").unwrap();

    // 1. `sign` requires -o FILE / -o - (never dumps raw binary to stdout by default).
    let missing_out = run(
        dir,
        &[
            "--data-dir",
            "data",
            "sign",
            "--passphrase-file",
            "pw",
            "body",
        ],
        b"",
        false,
    );
    assert!(missing_out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&missing_out.stderr).contains("--output <FILE>"),
        "{}",
        String::from_utf8_lossy(&missing_out.stderr)
    );

    let sig_out = run(
        dir,
        &[
            "--data-dir",
            "data",
            "sign",
            "--passphrase-file",
            "pw",
            "-o",
            "-",
            "body",
        ],
        b"",
        true,
    );
    assert_eq!(sig_out.stdout.len(), 29_889);
    fs::write(dir.join("body.sig"), &sig_out.stdout).unwrap();

    // 2. `verify` and `import` reject `--passphrase-file` when secret keyring is not needed.
    for args in [
        vec![
            "--data-dir",
            "data",
            "verify",
            "--passphrase-file",
            "no-such-pw",
            "-S",
            "body.sig",
            "body",
        ],
        vec![
            "--data-dir",
            "data",
            "verify",
            "--passphrase-file",
            "-",
            "-S",
            "body.sig",
            "-",
        ],
        vec![
            "--data-dir",
            "data",
            "verify",
            "-s",
            &alice_hex,
            "--passphrase-file",
            "pw",
            "-S",
            "body.sig",
            "body",
        ],
    ] {
        let res = run(dir, &args, b"", false);
        let err = String::from_utf8_lossy(&res.stderr);
        assert!(
            err.contains("--passphrase-file is only used when verifying a signer by nickname"),
            "{args:?}: {err}"
        );
    }

    let alice_pub = run(
        dir,
        &["--data-dir", "data", "export", "--passphrase-file", "pw"],
        b"",
        true,
    )
    .stdout;
    fs::write(dir.join("alice.pub"), &alice_pub).unwrap();

    for args in [
        vec![
            "--data-dir",
            "data",
            "import",
            "--passphrase-file",
            "no-such-pw",
            "alice.pub",
        ],
        vec![
            "--data-dir",
            "data",
            "import",
            "--passphrase-file",
            "-",
            "-",
        ],
    ] {
        let res = run(dir, &args, b"", false);
        let err = String::from_utf8_lossy(&res.stderr);
        assert!(
            err.contains("--passphrase-file is only used with --nickname"),
            "{args:?}: {err}"
        );
    }

    // 3. `encrypt -r` checks public.db before reading passphrase / unlocking secret.db.enc.
    fs::remove_file(dir.join("data").join("public.db")).unwrap();
    let no_pub = run(
        dir,
        &[
            "--data-dir",
            "data",
            "encrypt",
            "-r",
            &alice_hex,
            "--passphrase-file",
            "no-such-pw",
            "-o",
            "out.at",
            "body",
        ],
        b"",
        false,
    );
    let no_pub_err = String::from_utf8_lossy(&no_pub.stderr);
    assert!(
        no_pub_err.contains("keyring has no identities"),
        "{no_pub_err}"
    );
    assert!(!no_pub_err.contains("no-such-pw"), "{no_pub_err}");

    // 4. `import` warns on expired and not-yet-active KEM keys (and stays silent for signing-only).
    let mut expired = actual_trash::SecretKey::from_slh_seed(&[11u8; 96]);
    expired
        .add_kem_seed(
            &[11u8; 64],
            now.saturating_sub(7200),
            now.saturating_sub(60),
        )
        .unwrap();
    fs::write(
        dir.join("expired.pub"),
        expired.public_key_set().unwrap().encode(),
    )
    .unwrap();
    let imp_exp = run(
        dir,
        &["--data-dir", "warn-test", "import", "expired.pub"],
        b"",
        true,
    );
    let imp_exp_err = String::from_utf8_lossy(&imp_exp.stderr);
    assert!(
        imp_exp_err.contains(
            "Warning: 1 imported KEM key is already expired; identity has no active encryption keys"
        ),
        "{imp_exp_err}"
    );

    let mut future = actual_trash::SecretKey::from_slh_seed(&[12u8; 96]);
    future
        .add_kem_seed(&[12u8; 64], now + 3600, now + 7200)
        .unwrap();
    fs::write(
        dir.join("future.pub"),
        future.public_key_set().unwrap().encode(),
    )
    .unwrap();
    let imp_fut = run(
        dir,
        &["--data-dir", "warn-test", "import", "future.pub"],
        b"",
        true,
    );
    let imp_fut_err = String::from_utf8_lossy(&imp_fut.stderr);
    assert!(
        imp_fut_err.contains(
            "Warning: 1 imported KEM key is not yet active; identity has no active encryption keys"
        ),
        "{imp_fut_err}"
    );

    // Mixed active + expired: warns about expired key without claiming no active encryption keys.
    let mut mixed = actual_trash::SecretKey::from_slh_seed(&[13u8; 96]);
    mixed
        .add_kem_seed(
            &[13u8; 64],
            now.saturating_sub(7200),
            now.saturating_sub(60),
        )
        .unwrap();
    mixed
        .add_kem_seed(&[14u8; 64], now.saturating_sub(60), now + 3600)
        .unwrap();
    fs::write(
        dir.join("mixed.pub"),
        mixed.public_key_set().unwrap().encode(),
    )
    .unwrap();
    let imp_mix = run(
        dir,
        &["--data-dir", "warn-test", "import", "mixed.pub"],
        b"",
        true,
    );
    let imp_mix_err = String::from_utf8_lossy(&imp_mix.stderr);
    assert!(
        imp_mix_err.contains("Warning: 1 imported KEM key is already expired"),
        "{imp_mix_err}"
    );
    assert!(
        !imp_mix_err.contains("no active encryption keys"),
        "{imp_mix_err}"
    );

    // Signing-only key (0 KEM keys): no warning.
    let sign_only = actual_trash::SecretKey::from_slh_seed(&[15u8; 96]);
    fs::write(
        dir.join("signonly.pub"),
        sign_only.public_key_set().unwrap().encode(),
    )
    .unwrap();
    let imp_so = run(
        dir,
        &["--data-dir", "warn-test", "import", "signonly.pub"],
        b"",
        true,
    );
    let imp_so_err = String::from_utf8_lossy(&imp_so.stderr);
    assert!(!imp_so_err.contains("Warning:"), "{imp_so_err}");

    // 5. `verify -s <own-nickname>` trusts local secret identities even if `public.db` is absent
    // (consistent with `decrypt`).
    let verify_local = run(
        dir,
        &[
            "--data-dir",
            "data",
            "verify",
            "-s",
            "alice",
            "--passphrase-file",
            "pw",
            "-S",
            "body.sig",
            "body",
        ],
        b"",
        true,
    );
    assert_eq!(verify_local.stderr, b"Verified signature with alice\n");
}
