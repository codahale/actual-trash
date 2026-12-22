use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
    sync::LazyLock,
    thread,
};

#[path = "cli/properties.rs"]
mod properties;

fn run(dir: &Path, args: &[&str], stdin: &[u8], success: bool) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_actual-trash"))
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = child.stdin.take().unwrap();
    // Drain the output while writing so neither process blocks on a full pipe.
    let result = thread::scope(|s| {
        s.spawn(move || pipe.write_all(stdin).unwrap());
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

#[test]
fn subcommand_help_includes_examples_and_stream_defaults() {
    let tmp = tempfile::tempdir().unwrap();
    for command in [
        "keygen",
        "public-key",
        "encrypt",
        "decrypt",
        "sign",
        "verify",
    ] {
        let output = run(tmp.path(), &[command, "--help"], b"", true);
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(
            help.contains(&format!("Example\n  actual-trash {command} ")),
            "{help}"
        );
        if matches!(command, "encrypt" | "verify") {
            assert!(help.contains("Cannot write to stdout"), "{help}");
        } else {
            assert!(help.contains("stdout"), "{help}");
        }
        if matches!(command, "encrypt" | "decrypt" | "sign" | "verify") {
            assert!(help.contains("stdin"), "{help}");
        }
    }
}

#[test]
fn keygen_stores_the_selected_argon2_costs() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("pw"), "password").unwrap();
    // The first 16 base64url characters encode m, t and p as big-endian u32s.
    for (flags, prefix) in [
        (&[][..], "AAEAAAAAAAMAAAAE"),
        (&["--memory-kib", "8192"], "AAAgAAAAAAMAAAAE"),
        (
            &["--memory-kib", "8192", "--iterations", "1", "--lanes", "2"],
            "AAAgAAAAAAEAAAAC",
        ),
    ] {
        let args = [&["keygen", "--passphrase-file", "pw"][..], flags].concat();
        let stored = run(dir, &args, b"", true).stdout;
        assert!(stored.starts_with(prefix.as_bytes()));
        assert_eq!(stored.len(), actual_trash::SecretKey::ENCRYPTED_LEN + 1);
        let public = run(
            dir,
            &["public-key", "-i", "-", "--passphrase-file", "pw"],
            &stored,
            true,
        );
        actual_trash::PublicKey::decode(&public.stdout).unwrap();
    }
}

#[test]
fn keygen_rejects_invalid_costs_before_reading_the_passphrase() {
    let tmp = tempfile::tempdir().unwrap();
    for (flag, value) in [
        ("--memory-kib", "8191"),
        ("--memory-kib", "2097153"),
        ("--iterations", "0"),
        ("--iterations", "17"),
        ("--lanes", "0"),
        ("--lanes", "17"),
    ] {
        let bad = run(
            tmp.path(),
            &[
                "keygen",
                flag,
                value,
                "--passphrase-file",
                "missing",
                "-o",
                "key",
            ],
            b"",
            false,
        );
        assert!(
            String::from_utf8_lossy(&bad.stderr).contains("Argon2id"),
            "{flag} {value}"
        );
        assert!(!tmp.path().join("key").exists());
    }
}

#[test]
fn encrypt_requires_a_filename_before_opening_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = run(tmp.path(), &ENCRYPT, b"", false);
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--output <FILE>"));
    let stdout = run(
        tmp.path(),
        &[ENCRYPT.as_slice(), &["-o", "-"]].concat(),
        b"",
        false,
    );
    assert_eq!(
        stdout.stderr,
        b"actual-trash: encrypt requires a filename for -o\n"
    );
    assert!(stdout.stdout.is_empty());
}

#[test]
fn generated_keys_and_multiple_recipients_round_trip_through_files() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("pw"), "cafe\u{301}\r\nignored\n").unwrap();
    for id in ["alice", "bob"] {
        run(
            dir,
            &["keygen", "--passphrase-file", "pw", "-o", id],
            b"",
            true,
        );
        run(
            dir,
            &[
                "public-key",
                "-i",
                id,
                "--passphrase-file",
                "-",
                "-o",
                &format!("{id}.pub"),
            ],
            "café".as_bytes(),
            true,
        );
    }
    let body = b"contents\0\xff\n";
    let enc = run(
        dir,
        &[
            "encrypt",
            "-i",
            "alice",
            "--passphrase-file",
            "pw",
            "-r",
            "alice.pub",
            "-r",
            "bob.pub",
            "-o",
            "message",
        ],
        body,
        true,
    );
    let decrypt = [
        "decrypt",
        "-i",
        "bob",
        "--passphrase-file",
        "pw",
        "-s",
        "alice.pub",
        "message",
    ];
    assert!(enc.stdout.is_empty());
    let stdout = [decrypt.as_slice(), &["-o", "-"]].concat();
    let recovered = run(dir, &stdout, b"", true);
    assert_eq!(recovered.stdout, body);
    assert_eq!(
        recovered.stderr,
        b"Verified message from \"alice.pub\" for \"bob\"\n"
    );
    let quiet = run(dir, &[stdout.as_slice(), &["-q"]].concat(), b"", true);
    assert!(quiet.stderr.is_empty());
    assert_eq!(quiet.stdout, body);
    let mut file_args = decrypt.to_vec();
    file_args.extend(["-i", "alice", "-s", "bob.pub", "-o", "out"]);
    run(dir, &file_args, b"", true);
    assert_eq!(fs::read(dir.join("out")).unwrap(), body);
    fs::write(dir.join("out"), b"keep").unwrap();
    let exists = run(dir, &file_args, b"", false);
    assert!(String::from_utf8_lossy(&exists.stderr).contains("\"out\""));
    assert_eq!(fs::read(dir.join("out")).unwrap(), b"keep");
}

#[test]
fn decrypt_requires_explicit_output_before_opening_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    for flags in [[].as_slice(), &["--offset", "0"], &["--length", "1"]] {
        let args = [DECRYPT.as_slice(), flags].concat();
        let result = run(tmp.path(), &args, b"", false);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("--output <FILE>"));
    }
}

#[test]
fn check_reports_authenticated_size_without_writing_output() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    encrypt(dir, b"contents\0\xff\n");
    let check = [DECRYPT.as_slice(), &["message", "--check"]].concat();
    let checked = run(dir, &check, b"", true);
    assert!(checked.stdout.is_empty());
    let quiet_check = [check.as_slice(), &["--quiet"]].concat();
    let quiet = run(dir, &quiet_check, b"", true);
    assert!(quiet.stderr.is_empty() && quiet.stdout.is_empty());
    assert_eq!(
        checked.stderr,
        b"Verified message from \"pub\" for \"key\"\nOriginal file size: 11 bytes\n"
    );
    for path in ["out", "-"] {
        let args = [check.as_slice(), &["-o", path]].concat();
        let rejected = run(dir, &args, b"", false);
        assert_eq!(rejected.status.code(), Some(2));
        assert!(rejected.stdout.is_empty());
    }
    assert!(!dir.join("out").exists());
}

#[test]
fn rejected_messages_produce_no_output_even_in_quiet_mode() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let decrypt = [DECRYPT.as_slice(), &["message"]].concat();
    encrypt(dir, b"contents");
    let mut invalid = fs::read(dir.join("message")).unwrap();
    *invalid.last_mut().unwrap() ^= 1;
    fs::write(dir.join("message"), invalid).unwrap();
    for flags in [
        ["-o", "-"].as_slice(),
        &["--quiet", "-o", "-"],
        &["--check"],
        &["--check", "--quiet"],
        &["-o", "rejected"],
    ] {
        let args = [decrypt.as_slice(), flags].concat();
        let rejected = run(dir, &args, b"", false);
        assert!(rejected.stdout.is_empty());
        assert_eq!(rejected.stderr, b"actual-trash: message rejected\n");
    }
    assert!(!dir.join("rejected").exists());
}

#[test]
fn late_rejection_releases_only_the_verified_prefix_to_stdout() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let segment = 1 << 20;
    let body: Vec<_> = (0..=250u8).cycle().take(segment + 17).collect();
    encrypt(dir, &body);
    let mut message = fs::read(dir.join("message")).unwrap();
    *message.last_mut().unwrap() ^= 1;
    fs::write(dir.join("message"), message).unwrap();
    let files = fs::read_dir(dir).unwrap().count();

    for (flags, expected) in [
        (&["-o", "-"][..], &body[..segment]),
        (&["--check"][..], &[][..]),
        (&["-o", "rejected"][..], &[][..]),
    ] {
        let args = [DECRYPT.as_slice(), &["message"], flags].concat();
        let rejected = run(dir, &args, b"", false);
        assert!(rejected.stdout == expected);
        assert_eq!(rejected.stderr, b"actual-trash: message rejected\n");
    }
    assert!(!dir.join("rejected").exists());
    assert_eq!(fs::read_dir(dir).unwrap().count(), files);
}

#[test]
fn signing_and_verification_report_the_matching_signer_unless_quiet() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let other = actual_trash::SecretKey::generate().unwrap().public_key();
    fs::write(dir.join("other.pub"), other.encode()).unwrap();
    let body = b"contents\0\xff\n";
    run(
        dir,
        &["sign", "-i", "key", "--passphrase-file", "pw", "-o", "sig"],
        body,
        true,
    );
    let verify = ["verify", "-s", "other.pub", "-s", "pub", "-S", "sig"];
    let ok = run(dir, &verify, body, true);
    assert_eq!(ok.stderr, b"Verified signature with \"pub\"\n");
    fs::copy(dir.join("pub"), dir.join("alias.pub")).unwrap();
    let duplicate = [verify.as_slice(), &["-s", "alias.pub"]].concat();
    assert_eq!(run(dir, &duplicate, body, true).stderr, ok.stderr);
    let quiet = [verify.as_slice(), &["-q"]].concat();
    assert!(run(dir, &quiet, body, true).stderr.is_empty());
    assert_eq!(
        run(dir, &quiet, b"other", false).stderr,
        b"actual-trash: signature verification failed\n"
    );
    run(dir, &verify, b"other", false);
}

#[test]
fn verify_requires_distinct_signers_and_reports_only_successful_matches() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let body = b"release".as_slice();
    for name in ["alice", "bob"] {
        let key = actual_trash::SecretKey::generate().unwrap();
        fs::write(dir.join(name), key.public_key().encode()).unwrap();
        fs::write(dir.join(format!("{name}.sig")), key.sign(body).unwrap()).unwrap();
    }
    let args = [
        "verify",
        "-s",
        "bob",
        "-s",
        "alice",
        "-S",
        "alice.sig",
        "-S",
        "bob.sig",
    ];
    let ok = run(dir, &args, body, true);
    assert_eq!(
        ok.stderr,
        b"Verified signature with \"alice\"\nVerified signature with \"bob\"\n"
    );
    fs::copy(dir.join("alice.sig"), dir.join("bob.sig")).unwrap();
    let save = [args.as_slice(), &["-o", "verified"]].concat();
    let rejected = run(dir, &save, body, false);
    assert_eq!(
        rejected.stderr,
        b"actual-trash: signature verification failed\n"
    );
    assert!(!dir.join("verified").exists());
    run(
        dir,
        &[save.as_slice(), &["--threshold", "1"]].concat(),
        body,
        true,
    );
    assert_eq!(fs::read(dir.join("verified")).unwrap(), body);
    let one = [args.as_slice(), &["--threshold", "1"]].concat();
    let ok = run(dir, &one, body, true);
    assert_eq!(ok.stderr, b"Verified signature with \"alice\"\n");
    run(dir, &one, b"changed", false);
}

#[test]
fn impossible_thresholds_report_the_limiting_count() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let key = actual_trash::SecretKey::generate().unwrap();
    fs::write(dir.join("pub"), key.public_key().encode()).unwrap();
    fs::copy(dir.join("pub"), dir.join("copy")).unwrap();
    let verify = ["verify", "-s", "pub", "-S", "first", "-S", "second"];
    for (flags, expected) in [
        (&["--threshold", "0"][..], "--threshold must be at least 1"),
        (
            &["--threshold", "3"],
            "need at least 3 signature files (-S), got 2",
        ),
        (&[][..], "need at least 2 signer keys (-s), got 1"),
        (
            &["-s", "copy"],
            "need 2 distinct signer keys, got 1 after removing duplicates",
        ),
    ] {
        let args = [verify.as_slice(), flags].concat();
        let bad = run(dir, &args, b"", false);
        assert_eq!(
            String::from_utf8_lossy(&bad.stderr),
            format!("actual-trash: {expected}\n")
        );
    }
}

#[test]
fn verify_disqualifies_malformed_signatures_but_fails_on_io_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let key = actual_trash::SecretKey::generate().unwrap();
    fs::write(dir.join("pub"), key.public_key().encode()).unwrap();
    let body = b"release".as_slice();
    fs::write(dir.join("body"), body).unwrap();
    let sig = key.sign(body).unwrap();
    fs::write(dir.join("valid.sig"), sig).unwrap();
    let verify = ["verify", "-s", "pub", "-S", "bad.sig"];
    let either = [verify.as_slice(), &["-S", "valid.sig", "--threshold", "1"]].concat();
    for size in [0, sig.len() - 1, sig.len() + 1] {
        let mut bad = sig.to_vec();
        bad.resize(size, 0);
        fs::write(dir.join("bad.sig"), bad).unwrap();
        run(dir, &[verify.as_slice(), &["body"]].concat(), b"", false);
        run(dir, &either, body, true);
    }
    let args = [
        either.as_slice(),
        &["-S", "missing.sig", "-o", "out", "missing.body"],
    ]
    .concat();
    let result = run(dir, &args, b"", false);
    assert!(String::from_utf8_lossy(&result.stderr).contains("missing.sig"));
    assert!(!dir.join("out").exists());
}

#[test]
fn indexed_signatures_support_pipes_and_seekable_ranges() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let mut data: Vec<_> = (0..=250u8).cycle().take((1 << 20) + 7).collect();
    fs::write(dir.join("body"), &data).unwrap();
    let sign = ["sign", "-i", "key", "--passphrase-file", "pw", "--indexed"];
    let sig = run(dir, &sign, &data, true).stdout;
    assert_eq!(sig.len(), 4731 + 128);
    run(dir, &["verify", "-s", "pub", "-S", "-", "body"], &sig, true);
    run(
        dir,
        &[sign.as_slice(), &["-o", "sig", "body"]].concat(),
        b"",
        true,
    );
    let verify = ["verify", "-s", "pub", "-S", "sig"];
    run(dir, &verify, &data, true);
    let pipe = run(
        dir,
        &[verify.as_slice(), &["--length", "1"]].concat(),
        b"",
        false,
    );
    assert!(String::from_utf8_lossy(&pipe.stderr).contains("seekable"));

    let tail = [verify.as_slice(), &["--offset", "1048576", "body"]].concat();
    let range = [tail.as_slice(), &["--length", "3", "-o"]].concat();
    data[0] ^= 1;
    fs::write(dir.join("body"), &data).unwrap();
    run(dir, &[verify.as_slice(), &["body"]].concat(), b"", false);
    let ok = run(dir, &[range.as_slice(), &["part"]].concat(), b"", true);
    assert_eq!(ok.stderr, b"Verified requested range with \"pub\"\n");
    assert_eq!(fs::read(dir.join("part")).unwrap(), data[1048576..1048579]);
    assert!(
        run(dir, &[tail.as_slice(), &["-q"]].concat(), b"", true)
            .stderr
            .is_empty()
    );
    *data.last_mut().unwrap() ^= 1;
    fs::write(dir.join("body"), &data).unwrap();
    run(dir, &[range.as_slice(), &["bad"]].concat(), b"", false);
    assert!(!dir.join("bad").exists());
}

#[test]
fn only_indexed_signatures_count_for_a_range() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let [a, b] = [1, 2].map(|x| actual_trash::SecretKey::from_seed(&[x; 32]).unwrap());
    let body = b"release".as_slice();
    fs::write(dir.join("body"), body).unwrap();
    fs::write(dir.join("a"), a.public_key().encode()).unwrap();
    fs::write(dir.join("b"), b.public_key().encode()).unwrap();
    fs::write(dir.join("flat"), a.sign(body).unwrap()).unwrap();
    let mut sig = Vec::new();
    b.sign_indexed(body, std::io::Cursor::new(Vec::new()), &mut sig)
        .unwrap();
    fs::write(dir.join("indexed"), sig).unwrap();
    let verify = [
        "verify", "-s", "a", "-s", "b", "-S", "flat", "-S", "indexed", "body",
    ];
    run(dir, &verify, b"", true);
    let range = [verify.as_slice(), &["--length", "1"]].concat();
    run(dir, &range, b"", false);
    let ok = run(
        dir,
        &[range.as_slice(), &["--threshold", "1"]].concat(),
        b"",
        true,
    );
    assert_eq!(ok.stderr, b"Verified requested range with \"b\"\n");
}

#[test]
fn verify_publishes_only_the_verified_bytes_from_a_pipe() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let key = actual_trash::SecretKey::generate().unwrap();
    let mut data: Vec<_> = (0..=255u8).cycle().take((9 << 20) + 1).collect();
    fs::write(dir.join("pub"), key.public_key().encode()).unwrap();
    fs::write(dir.join("sig"), key.sign(&data[..]).unwrap()).unwrap();
    let args = ["verify", "-s", "pub", "-S", "sig", "-o", "out"];
    data[0] ^= 1;
    let rejected = run(dir, &args, &data, false);
    assert!(rejected.stdout.is_empty());
    assert_eq!(
        rejected.stderr,
        b"actual-trash: signature verification failed\n"
    );
    assert_eq!(fs::read_dir(dir).unwrap().count(), 2);
    data[0] ^= 1;
    let ok = run(dir, &args, &data, true);
    assert!(ok.stdout.is_empty());
    assert!(fs::read(dir.join("out")).unwrap() == data);
    let rejected = run(
        dir,
        &["verify", "-s", "pub", "-S", "sig", "-o", "-"],
        b"",
        false,
    );
    assert!(rejected.stdout.is_empty());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("verify -o FILE"));
}

#[test]
fn existing_outputs_are_rejected_before_opening_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("out"), b"keep").unwrap();
    for args in [
        ["keygen", "--passphrase-file", "missing"].as_slice(),
        &["public-key", "-i", "key", "--passphrase-file", "missing"],
        &ENCRYPT,
        &DECRYPT,
        &["sign", "-i", "key", "--passphrase-file", "missing"],
        &["verify", "-s", "missing", "-S", "sig"],
    ] {
        let result = run(dir, &[args, &["-o", "out"]].concat(), b"", false);
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("\"out\""),
            "{args:?}"
        );
    }
    assert_eq!(fs::read(dir.join("out")).unwrap(), b"keep");
}

#[test]
fn filesystem_errors_identify_the_path() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let missing = run(
        dir,
        &["keygen", "--passphrase-file", "missing.pw"],
        b"",
        false,
    );
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing.pw"));

    fs::create_dir(dir.join("directory.pw")).unwrap();
    let directory = run(
        dir,
        &["keygen", "--passphrase-file", "directory.pw"],
        b"",
        false,
    );
    assert!(String::from_utf8_lossy(&directory.stderr).contains("directory.pw"));

    let output = run(
        dir,
        &["keygen", "--passphrase-file", "-", "-o", "missing/new.key"],
        b"pw",
        false,
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("new.key"));
}

#[test]
fn invalid_keys_identify_the_failing_path() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let mut bad_key = fs::read(dir.join("pub")).unwrap();
    // Nonzero discarded bits in the final base64 digit.
    bad_key[actual_trash::PublicKey::ENCODED_LEN - 1] = b'B';
    fs::write(dir.join("bad.pub"), bad_key).unwrap();
    let bad = run(
        dir,
        &[ENCRYPT.as_slice(), &["-r", "bad.pub", "-o", "message"]].concat(),
        b"",
        false,
    );
    assert_eq!(
        bad.stderr,
        b"actual-trash: \"bad.pub\": invalid public key\n"
    );
    assert!(bad.stdout.is_empty());

    fs::write(dir.join("pw"), "different").unwrap();
    let bad = run(
        dir,
        &[ENCRYPT.as_slice(), &["-o", "message"]].concat(),
        b"",
        false,
    );
    assert_eq!(
        bad.stderr,
        b"actual-trash: \"key\": could not unlock secret key. Check the key file and passphrase\n"
    );
}

#[test]
fn encrypt_to_self_alone_and_with_other_recipients() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let bob = actual_trash::SecretKey::generate().unwrap();
    fs::write(dir.join("bob.pub"), bob.public_key().encode()).unwrap();
    let args = ["encrypt", "-i", "key", "--passphrase-file", "pw"];
    run(
        dir,
        &[args.as_slice(), &["-o", "message"]].concat(),
        b"",
        false,
    );
    let to_self = [args.as_slice(), &["--to-self"]].concat();
    let body = b"message";
    let shared = [to_self.as_slice(), &["-r", "bob.pub"]].concat();
    for (args, path) in [(&to_self, "self"), (&shared, "shared")] {
        run(dir, &[args.as_slice(), &["-o", path]].concat(), body, true);
        let plain = run(
            dir,
            &[DECRYPT.as_slice(), &[path, "-o", "-"]].concat(),
            b"",
            true,
        );
        assert_eq!(plain.stdout, body);
    }
    let sender = actual_trash::PublicKey::decode(&fs::read(dir.join("pub")).unwrap()).unwrap();
    let mut plain = Vec::new();
    actual_trash::decrypt(
        &[bob],
        &[sender],
        fs::File::open(dir.join("shared")).unwrap(),
        &mut plain,
    )
    .unwrap();
    assert_eq!(plain, body);
    let bad = run(
        dir,
        &[ENCRYPT.as_slice(), &["--to-self", "-o", "message"]].concat(),
        b"",
        false,
    );
    assert_eq!(
        bad.stderr,
        b"actual-trash: --to-self already includes the recipient key in \"pub\"\n"
    );
    assert!(bad.stdout.is_empty());
}

#[test]
fn duplicate_recipients_name_both_files_before_unlocking() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let pk = actual_trash::SecretKey::generate()
        .unwrap()
        .public_key()
        .encode();
    fs::write(dir.join("bob.pub"), &pk).unwrap();
    fs::write(dir.join("robert.pub"), format!("{pk}\n")).unwrap();
    let bad = run(
        dir,
        &[
            "encrypt",
            "-i",
            "missing.key",
            "-r",
            "bob.pub",
            "-r",
            "robert.pub",
            "-o",
            "message",
        ],
        b"",
        false,
    );
    assert_eq!(
        bad.stderr,
        b"actual-trash: \"robert.pub\" and \"bob.pub\" contain the same recipient key\n"
    );
    assert!(bad.stdout.is_empty());
}

#[test]
fn all_secret_key_files_are_read_before_the_passphrase() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    fs::write(dir.join("msg"), b"").unwrap();
    for args in [
        ["public-key"].as_slice(),
        &["sign"],
        &["encrypt", "-r", "pub", "-o", "message"],
        &["decrypt", "-s", "pub", "-i", "key", "-o", "-", "msg"],
    ] {
        let args = [
            args,
            &["-i", "missing.key", "--passphrase-file", "missing.pw"],
        ]
        .concat();
        let bad = run(dir, &args, b"", false);
        assert!(
            String::from_utf8_lossy(&bad.stderr).contains("missing.key"),
            "{args:?}"
        );
    }
}

#[test]
fn missing_body_is_reported_before_reading_the_passphrase() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    for args in [
        ["sign", "-i", "key"].as_slice(),
        &["encrypt", "-i", "key", "-r", "pub", "-o", "message"],
    ] {
        let args = [args, &["--passphrase-file", "missing.pw", "missing.body"]].concat();
        let bad = run(dir, &args, b"", false);
        assert!(
            String::from_utf8_lossy(&bad.stderr).contains("missing.body"),
            "{args:?}"
        );
    }
}

#[test]
fn passphrase_file_limits_the_first_line_before_normalization() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("pw");
    let args = [
        "keygen",
        "--passphrase-file",
        "pw",
        "--memory-kib",
        "8192",
        "--iterations",
        "1",
    ];
    let limit = "é".repeat(32 * 1024);
    let pw = actual_trash::Passphrase::new(&limit).unwrap();
    for suffix in ["", "\nignored", "\r\nignored"] {
        fs::write(&path, format!("{limit}{suffix}")).unwrap();
        let stored = run(tmp.path(), &args, b"", true).stdout;
        actual_trash::SecretKey::decrypt(&stored, &pw).unwrap();
    }

    // Decomposing the last character adds one byte but leaves NFC unchanged.
    let oversized = format!("{}e\u{301}", &limit[..limit.len() - 2]);
    for suffix in ["", "\n", "\r\n"] {
        fs::write(&path, format!("{oversized}{suffix}")).unwrap();
        let result = run(tmp.path(), &args, b"", false);
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("64 KiB"));
    }
}

#[test]
fn rejects_empty_bom_and_invalid_utf8_passphrases() {
    let tmp = tempfile::tempdir().unwrap();
    for pw in [b"\n".as_slice(), b"\xef\xbb\xbfpass", b"\xff"] {
        let result = run(tmp.path(), &["keygen", "--passphrase-file", "-"], pw, false);
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn key_file_and_passphrase_limits_precede_output_publication() {
    use actual_trash::{Argon2Params, Passphrase, PublicKey, SecretKey};

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let line = "x".repeat(64 * 1024);
    let password = Passphrase::new(&line).unwrap();
    let key = SecretKey::from_seed(&[1; 32]).unwrap();
    let stored = key
        .encrypt_with_params(&password, Argon2Params::new(8192, 1, 1).unwrap())
        .unwrap();
    let public = key.public_key().encode();
    assert_eq!(stored.len(), SecretKey::ENCRYPTED_LEN);
    assert_eq!(public.len(), PublicKey::ENCODED_LEN);
    fs::write(dir.join("pw"), format!("{line}\r\nignored")).unwrap();
    let args = [ENCRYPT.as_slice(), &["-o", "message"]].concat();
    for (path, text, error) in [
        ("pub", &public, "invalid public key"),
        (
            "key",
            &stored,
            "could not unlock secret key. Check the key file and passphrase",
        ),
    ] {
        fs::write(dir.join("key"), &stored).unwrap();
        fs::write(dir.join("pub"), &public).unwrap();
        for invalid in [text[..text.len() - 1].to_owned(), format!("{text}\nX")] {
            fs::write(dir.join(path), invalid).unwrap();
            let result = run(dir, &args, b"", false);
            assert_eq!(result.status.code(), Some(1));
            assert_eq!(
                result.stderr,
                format!("actual-trash: {path:?}: {error}\n").as_bytes()
            );
            assert!(result.stdout.is_empty());
            assert!(!dir.join("message").exists());
        }
    }
    fs::write(dir.join("key"), format!("{stored}\n")).unwrap();
    fs::write(dir.join("pub"), format!("{public}\n")).unwrap();
    fs::write(dir.join("pw"), format!("{line}x\n")).unwrap();
    let bad = run(dir, &args, b"", false);
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(
        bad.stderr,
        b"actual-trash: \"pw\": passphrase exceeds 64 KiB\n"
    );
    assert!(bad.stdout.is_empty());
    assert!(!dir.join("message").exists());
    fs::write(dir.join("pw"), format!("{line}\r\nignored")).unwrap();
    let good = run(dir, &args, b"data", true);
    assert_eq!(good.status.code(), Some(0));
    assert!(good.stderr.is_empty() && good.stdout.is_empty());
    let message = fs::read(dir.join("message")).unwrap();
    let mut out = Vec::new();
    let sender = key.public_key();
    actual_trash::decrypt(&[key], &[sender], message.as_slice(), &mut out).unwrap();
    assert_eq!(out, b"data");
}

fn keypair_dir() -> tempfile::TempDir {
    const PASSWORD: &str = "password";
    static PAIR: LazyLock<(String, String)> = LazyLock::new(|| {
        let key = actual_trash::SecretKey::generate().unwrap();
        let pw = actual_trash::Passphrase::new(PASSWORD).unwrap();
        let params = actual_trash::Argon2Params::new(8192, 1, 1).unwrap();
        let encrypted = key.encrypt_with_params(&pw, params).unwrap();
        (format!("{encrypted}\n"), format!("{}\n", key.public_key()))
    });
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let (encrypted, public) = &*PAIR;
    fs::write(dir.join("pw"), PASSWORD).unwrap();
    fs::write(dir.join("key"), encrypted).unwrap();
    fs::write(dir.join("pub"), public).unwrap();
    tmp
}

const ENCRYPT: [&str; 7] = [
    "encrypt",
    "-i",
    "key",
    "--passphrase-file",
    "pw",
    "-r",
    "pub",
];
const DECRYPT: [&str; 7] = [
    "decrypt",
    "-i",
    "key",
    "--passphrase-file",
    "pw",
    "-s",
    "pub",
];

fn encrypt(dir: &Path, body: &[u8]) {
    let args = [ENCRYPT.as_slice(), &["-o", "message"]].concat();
    let result = run(dir, &args, body, true);
    assert!(result.stdout.is_empty());
}

#[test]
fn range_decryption_rejects_piped_input_before_opening_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let result = run(
        tmp.path(),
        &[DECRYPT.as_slice(), &["--offset", "0", "-o", "-"]].concat(),
        b"",
        false,
    );
    assert!(result.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("seekable input file"), "{stderr}");
}

#[test]
fn ranges_are_exact_and_require_authentication_of_the_requested_leaf() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let body = b"0123456789";
    encrypt(dir, body);
    let mut msg = fs::read(dir.join("message")).unwrap();
    let args = [DECRYPT.as_slice(), &["message"]].concat();
    let extract = |flags: &[&str], success| {
        run(
            dir,
            &[args.as_slice(), &["-o", "-"], flags].concat(),
            b"",
            success,
        )
    };
    let part = extract(&["--offset", "3", "--length", "2"], true);
    assert_eq!(part.stdout, b"34");
    assert_eq!(
        part.stderr,
        b"Verified requested range from \"pub\" for \"key\"\n"
    );
    assert_eq!(extract(&["--offset", "7"], true).stdout, b"789");
    assert_eq!(extract(&["--length", "4"], true).stdout, b"0123");
    assert!(
        extract(&["--offset", "10", "--length", "0"], true)
            .stdout
            .is_empty()
    );
    for (flags, expected) in [
        (
            ["--offset", "11"].as_slice(),
            "--offset 11 is past the end of the original file (maximum 10)",
        ),
        (
            &["--offset", "1", "--length", "18446744073709551615"],
            "--length 18446744073709551615 is too large at offset 1 (maximum 9)",
        ),
    ] {
        let rejected = extract(flags, false);
        assert!(rejected.stdout.is_empty());
        assert_eq!(
            rejected.stderr,
            format!("actual-trash: {expected}\n").as_bytes()
        );
    }
    for flags in [["--check", "--length", "1"], ["--check", "--offset", "0"]] {
        let rejected = run(dir, &[args.as_slice(), &flags].concat(), b"", false);
        assert_eq!(rejected.status.code(), Some(2));
        assert!(rejected.stdout.is_empty());
    }
    *msg.last_mut().unwrap() ^= 1;
    fs::write(dir.join("message"), &msg).unwrap();
    let rejected = run(
        dir,
        &[args.as_slice(), &["--offset", "5", "-o", "out"]].concat(),
        b"",
        false,
    );
    assert_eq!(rejected.stderr, b"actual-trash: message rejected\n");
    assert!(!dir.join("out").exists());
}

#[test]
fn decrypted_ranges_match_plaintext_slices() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let segment = 1 << 20;
    let body: Vec<_> = (0..=250u8).cycle().take(segment + 17).collect();
    encrypt(dir, &body);

    for offset in [0, segment - 1, segment, segment + 1, body.len() - 1] {
        let remaining = body.len() - offset;
        for length in BTreeSet::from([0, 2, remaining, remaining + 1]) {
            let expected = body.get(offset..offset + length);
            let start = offset.to_string();
            let count = length.to_string();
            let args = [
                DECRYPT.as_slice(),
                &["message", "--offset", &start, "--length", &count, "-o", "-"],
            ]
            .concat();
            let result = run(dir, &args, b"", expected.is_some());
            assert!(result.stdout == expected.unwrap_or_default(), "{args:?}");
        }
    }
}

#[test]
fn range_output_spans_partial_and_full_segments() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let segment = 1 << 20;
    let body: Vec<_> = (0..=250u8).cycle().take(2 * segment + 17).collect();
    encrypt(dir, &body);
    let offset = segment - 3;
    let length = segment + 6;
    let start = offset.to_string();
    let count = length.to_string();
    let args = [
        DECRYPT.as_slice(),
        &[
            "message", "--offset", &start, "--length", &count, "-o", "out",
        ],
    ]
    .concat();
    let result = run(dir, &args, b"", true);
    assert!(result.stdout.is_empty());
    assert!(fs::read(dir.join("out")).unwrap() == body[offset..offset + length]);
}

#[test]
fn range_commands_publish_only_after_the_last_requested_segment_verifies() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let body: Vec<_> = (0..=250u8).cycle().take((1 << 20) + 7).collect();
    fs::write(dir.join("body"), &body).unwrap();
    encrypt(dir, &body);
    let sign = [
        "sign",
        "-i",
        "key",
        "--passphrase-file",
        "pw",
        "--indexed",
        "-o",
        "sig",
        "body",
    ];
    run(dir, &sign, b"", true);
    let verify = ["verify", "-s", "pub", "-S", "sig"];
    let invalid = "file size, encrypted message size or output position out of bounds";
    for (command, path, past_end, too_long, rejected, verified) in [
        (
            DECRYPT.as_slice(),
            "message",
            "--offset 1048584 is past the end of the original file (maximum 1048583)",
            "--length 8 is too large at offset 1048576 (maximum 7)",
            "message rejected",
            "Verified requested range from \"pub\" for \"key\"",
        ),
        (
            verify.as_slice(),
            "body",
            invalid,
            invalid,
            "signature verification failed",
            "Verified requested range with \"pub\"",
        ),
    ] {
        let extract = |start: &str, len: &str, output: &str, success| {
            let flags = [path, "--offset", start, "--length", len, "-o", output];
            let result = run(dir, &[command, &flags].concat(), b"", success);
            assert!(result.stdout.is_empty());
            if !success {
                assert!(!dir.join(output).exists());
            }
            result
        };
        for (start, len, reason) in [("1048584", "0", past_end), ("1048576", "8", too_long)] {
            let bad = extract(start, len, "out", false);
            assert_eq!(bad.status.code(), Some(1));
            assert_eq!(bad.stderr, format!("actual-trash: {reason}\n").as_bytes());
        }
        for (start, len, flag) in [
            ("18446744073709551616", "1", "--offset"),
            ("0", "18446744073709551616", "--length"),
        ] {
            let bad = extract(start, len, "out", false);
            assert_eq!(bad.status.code(), Some(2));
            let error = String::from_utf8(bad.stderr).unwrap();
            assert!(
                error.contains(flag) && error.contains("18446744073709551616"),
                "{error}"
            );
        }
        let empty = extract("1048583", "0", "empty", true);
        assert_eq!(empty.stderr, format!("{verified}\n").as_bytes());
        assert_eq!(fs::read(dir.join("empty")).unwrap(), b"");
        fs::remove_file(dir.join("empty")).unwrap();

        // The first three bytes pass before the next segment fails.
        let mut bytes = fs::read(dir.join(path)).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(dir.join(path), &bytes).unwrap();
        let count = fs::read_dir(dir).unwrap().count();
        let bad = extract("1048573", "4", "out", false);
        assert_eq!(bad.status.code(), Some(1));
        assert_eq!(bad.stderr, format!("actual-trash: {rejected}\n").as_bytes());
        assert_eq!(fs::read_dir(dir).unwrap().count(), count);
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(dir.join(path), &bytes).unwrap();
        let ok = extract("1048573", "4", "out", true);
        assert_eq!(ok.status.code(), Some(0));
        assert_eq!(ok.stderr, format!("{verified}\n").as_bytes());
        assert_eq!(fs::read(dir.join("out")).unwrap(), &body[1048573..1048577]);
        fs::remove_file(dir.join("out")).unwrap();
    }
}

#[test]
fn streaming_encryption_and_plaintext_output_larger_than_a_batch() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let body = vec![7; 9 << 20];
    encrypt(dir, &body);
    let message = fs::read(dir.join("message")).unwrap();
    let dec = run(
        dir,
        &[DECRYPT.as_slice(), &["-o", "-"]].concat(),
        &message,
        true,
    );
    let check = run(
        dir,
        &[DECRYPT.as_slice(), &["--check"]].concat(),
        &message,
        true,
    );
    assert!(check.stdout.is_empty());
    assert!(dec.stdout == body);
}

#[test]
#[cfg(any(unix, windows))]
fn redirected_file_preserves_the_starting_offset() {
    use std::io::{Seek, SeekFrom};

    let tmp = keypair_dir();
    let dir = tmp.path();
    let body = vec![7; (1 << 20) + 1];
    encrypt(dir, &body);
    let mut file = fs::File::create_new(dir.join("prefixed")).unwrap();
    file.write_all(b"prefix").unwrap();
    file.write_all(&fs::read(dir.join("message")).unwrap())
        .unwrap();
    file.seek(SeekFrom::Start(6)).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_actual-trash"))
        .current_dir(dir)
        .args(DECRYPT)
        .args(["-o", "-"])
        .env("TMPDIR", dir.join("missing"))
        .env("TMP", dir.join("missing"))
        .stdin(file)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.stdout == body);
}

#[test]
fn only_a_literal_dash_selects_standard_streams() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    fs::create_dir(dir.join("-")).unwrap();
    let output = run(
        dir,
        &[
            "public-key",
            "-i",
            "key",
            "--passphrase-file",
            "pw",
            "--output=-/",
        ],
        b"",
        false,
    );
    assert!(output.stdout.is_empty());

    let input = run(
        dir,
        &["sign", "-i", "key", "--passphrase-file=-/."],
        b"",
        false,
    );
    assert!(String::from_utf8_lossy(&input.stderr).contains("-/."));
}

#[test]
fn rejects_stdin_conflicts_before_reading() {
    let tmp = tempfile::tempdir().unwrap();
    // No named file exists and stdin is empty, so reading any input first
    // would report a different error.
    for args in [
        ["public-key", "-i", "-", "--passphrase-file", "-"].as_slice(),
        &[
            "encrypt", "-i", "key", "-r", "-", "-r", "-", "-o", "message", "body",
        ],
        &[
            "encrypt",
            "-i",
            "key",
            "--passphrase-file",
            "-",
            "-r",
            "pub",
            "-o",
            "message",
        ],
        &["decrypt", "-i", "-", "-s", "pub", "-o", "-"],
        &["decrypt", "-i", "key", "-s", "-", "-o", "-", "-"],
        &["sign", "-i", "key", "--passphrase-file", "-"],
        &["verify", "-s", "pub", "-S", "-"],
        &["verify", "-s", "pub", "-S", "-", "-S", "-", "body"],
    ] {
        let result = run(tmp.path(), args, b"", false);
        assert_eq!(
            String::from_utf8_lossy(&result.stderr),
            "actual-trash: only one input can use stdin\n",
            "{args:?}"
        );
    }
}

#[test]
#[cfg(any(unix, windows))]
fn write_only_stdin_does_not_sign_an_empty_file() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let result = Command::new(env!("CARGO_BIN_EXE_actual-trash"))
        .current_dir(dir)
        .args(["sign", "-i", "key", "--passphrase-file", "pw"])
        .stdin(fs::File::create(dir.join("write-only")).unwrap())
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
}

#[test]
#[cfg(any(unix, windows))]
fn read_only_stdout_fails_the_command() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let result = Command::new(env!("CARGO_BIN_EXE_actual-trash"))
        .current_dir(dir)
        .args(["public-key", "-i", "key", "--passphrase-file", "pw"])
        .stdout(fs::File::open(dir.join("pub")).unwrap())
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
}

#[test]
fn closed_stderr_does_not_change_the_exit_status() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    fs::write(dir.join("body"), b"contents").unwrap();
    encrypt(dir, b"contents");
    let sign = ["sign", "-i", "key", "--passphrase-file", "pw", "-o", "sig"];
    run(dir, &sign, b"contents", true);

    let status = |args: &[&str]| {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        Command::new(env!("CARGO_BIN_EXE_actual-trash"))
            .current_dir(dir)
            .args(args)
            .stderr(writer)
            .status()
            .unwrap()
            .code()
    };
    let decrypt = [DECRYPT.as_slice(), &["message", "-o", "out"]].concat();
    assert_eq!(status(&decrypt), Some(0));
    assert_eq!(fs::read(dir.join("out")).unwrap(), b"contents");
    assert_eq!(
        status(&["verify", "-s", "pub", "-S", "sig", "body"]),
        Some(0)
    );
    assert_eq!(status(&["verify", "-s", "pub", "-S", "sig", "pw"]), Some(1));
}
