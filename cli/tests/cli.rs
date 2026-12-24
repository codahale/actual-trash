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
        if command == "verify" {
            assert!(help.contains("Cannot write to stdout"), "{help}");
        } else {
            assert!(help.contains("stdout"), "{help}");
        }
        if matches!(command, "encrypt" | "decrypt" | "sign" | "verify") {
            assert!(help.contains("stdin"), "{help}");
        }
    }
}

fn decode_base64url_prefix(text: &[u8]) -> [u8; 13] {
    let val = |b: u8| match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => panic!("invalid base64url byte {b}"),
    };
    let mut out = Vec::with_capacity(15);
    for chunk in text[..20].as_chunks::<4>().0 {
        let n = (u32::from(val(chunk[0])) << 18)
            | (u32::from(val(chunk[1])) << 12)
            | (u32::from(val(chunk[2])) << 6)
            | u32::from(val(chunk[3]));
        out.extend_from_slice(&n.to_be_bytes()[1..]);
    }
    out[..13].try_into().unwrap()
}

const STORED_1_LEN: usize = 424;
const PUB_1_LEN: usize = 41_923;

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn active_key() -> actual_trash::SecretKey {
    let now = now_unix();
    actual_trash::SecretKey::generate(now.saturating_sub(60), now + 365 * 86_400).unwrap()
}

fn active_seeded_key(id: u8) -> actual_trash::SecretKey {
    let now = now_unix();
    let mut key = actual_trash::SecretKey::from_slh_seed(&[id; 96]);
    key.add_kem_seed(
        &[id.wrapping_add(1); 64],
        now.saturating_sub(60),
        now + 365 * 86_400,
    )
    .unwrap();
    key
}

#[test]
fn keygen_stores_the_selected_argon2_costs() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("pw"), "password").unwrap();
    // The first 13 decoded bytes encode version (1) and big-endian m, t, p.
    for (flags, expected) in [
        (&[][..], (65_536u32, 3u32, 4u32)),
        (&["--memory-kib", "32768"], (32_768, 3, 4)),
        (
            &["--memory-kib", "32768", "--iterations", "2", "--lanes", "2"],
            (32_768, 2, 2),
        ),
    ] {
        let args = [&["keygen", "--passphrase-file", "pw"][..], flags].concat();
        let stored = run(dir, &args, b"", true).stdout;
        assert_eq!(stored.len(), STORED_1_LEN + 1);
        let header = decode_base64url_prefix(&stored);
        assert_eq!(header[0], 1);
        let m = u32::from_be_bytes(header[1..5].try_into().unwrap());
        let t = u32::from_be_bytes(header[5..9].try_into().unwrap());
        let p = u32::from_be_bytes(header[9..13].try_into().unwrap());
        assert_eq!((m, t, p), expected);
        let public = run(
            dir,
            &["public-key", "-i", "-", "--passphrase-file", "pw"],
            &stored,
            true,
        );
        let decoded = actual_trash::PublicKeySet::decode(&public.stdout).unwrap();
        assert_eq!(decoded.kem_keys().len(), 1);
    }
}

#[test]
fn keygen_rejects_invalid_costs_before_reading_the_passphrase() {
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
fn encrypt_requires_output_flag_and_streams_to_stdout() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let missing = run(dir, &ENCRYPT, b"", false);
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--output <FILE>"));
    let body = b"pipe-to-pipe";
    let enc = run(
        dir,
        &[ENCRYPT.as_slice(), &["-o", "-"]].concat(),
        body,
        true,
    );
    assert!(enc.stderr.is_empty());
    let dec = run(
        dir,
        &[DECRYPT.as_slice(), &["-o", "-"]].concat(),
        &enc.stdout,
        true,
    );
    assert_eq!(dec.stdout, body);
}

#[test]
fn generated_keys_and_multiple_recipients_round_trip_through_files() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("pw"), "café\r\n").unwrap();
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
    // Raw UTF-8: NFD does not unlock an NFC passphrase.
    let nfd = run(
        dir,
        &["public-key", "-i", "alice", "--passphrase-file", "-"],
        "cafe\u{301}".as_bytes(),
        false,
    );
    assert!(nfd.stdout.is_empty());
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
    invalid[HEADER_1] ^= 1;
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

const PREFIX: usize = 30_143;
const RECIPIENT_ENTRY_SIZE: usize = 2_104;
const HEADER_1: usize = PREFIX + RECIPIENT_ENTRY_SIZE;
const SUBTREE_CERT_SIZE: usize = 2_384;
const CHUNK_HEADER_SIZE: usize = 2_397;
const TRAILER_SIZE: usize = 2_176;

#[test]
fn late_rejection_releases_only_the_verified_prefix_to_stdout() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let chunk = actual_trash::CHUNK_SIZE;
    let body: Vec<_> = (0..=250u8).cycle().take(chunk + 17).collect();
    encrypt(dir, &body);
    let mut message = fs::read(dir.join("message")).unwrap();
    // Corrupt the last byte of chunk 1 ciphertext.
    let chunk1_end = HEADER_1 + chunk + 3 * SUBTREE_CERT_SIZE + CHUNK_HEADER_SIZE + 17 - 1;
    message[chunk1_end] ^= 1;
    fs::write(dir.join("message"), &message).unwrap();
    let files = fs::read_dir(dir).unwrap().count();

    for (flags, expected) in [
        (&["-o", "-"][..], &body[..chunk]),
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

    // Corrupting the trailer releases both verified chunks to stdout before failing.
    message[chunk1_end] ^= 1;
    *message.last_mut().unwrap() ^= 1;
    fs::write(dir.join("message"), &message).unwrap();
    let rejected = run(
        dir,
        &[DECRYPT.as_slice(), &["message", "-o", "-"]].concat(),
        b"",
        false,
    );
    assert!(rejected.stdout == body);
    assert_eq!(rejected.stderr, b"actual-trash: message rejected\n");
    let rejected = run(
        dir,
        &[DECRYPT.as_slice(), &["message", "-o", "rejected"]].concat(),
        b"",
        false,
    );
    assert!(rejected.stdout.is_empty());
    assert!(!dir.join("rejected").exists());
}

#[test]
fn signing_and_verification_report_the_matching_signer_unless_quiet() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let other = actual_trash::SecretKey::generate_signing_only()
        .unwrap()
        .public_key_set()
        .unwrap();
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
fn verify_rejects_malformed_signatures_and_reports_io_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let key = actual_trash::SecretKey::generate_signing_only().unwrap();
    fs::write(dir.join("pub"), key.public_key_set().unwrap().encode()).unwrap();
    let body = b"release".as_slice();
    fs::write(dir.join("body"), body).unwrap();
    let sig = key.sign(body).unwrap();
    let verify = ["verify", "-s", "pub", "-S", "bad.sig"];
    for size in [0, sig.len() - 1, sig.len() + 1] {
        let mut bad = sig.to_vec();
        bad.resize(size, 0);
        fs::write(dir.join("bad.sig"), bad).unwrap();
        let res = run(dir, &[verify.as_slice(), &["body"]].concat(), b"", false);
        assert_eq!(res.stderr, b"actual-trash: signature verification failed\n");
    }
    let result = run(
        dir,
        &[
            "verify",
            "-s",
            "pub",
            "-S",
            "missing.sig",
            "-o",
            "out",
            "missing.body",
        ],
        b"",
        false,
    );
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
    assert_eq!(sig.len(), actual_trash::FLAT_SIGNATURE_SIZE + 8 + 64 + 128);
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
    let [a, b] = [1, 2].map(|x| actual_trash::SecretKey::from_slh_seed(&[x; 96]));
    let body = b"release".as_slice();
    fs::write(dir.join("body"), body).unwrap();
    fs::write(dir.join("a"), a.public_key_set().unwrap().encode()).unwrap();
    fs::write(dir.join("b"), b.public_key_set().unwrap().encode()).unwrap();
    fs::write(dir.join("flat"), a.sign(body).unwrap()).unwrap();
    let mut sig = Vec::new();
    b.sign_indexed(body, std::io::Cursor::new(Vec::new()), &mut sig)
        .unwrap();
    fs::write(dir.join("indexed"), sig).unwrap();
    run(
        dir,
        &["verify", "-s", "a", "-s", "b", "-S", "flat", "body"],
        b"",
        true,
    );
    run(
        dir,
        &[
            "verify", "-s", "a", "-s", "b", "-S", "flat", "--length", "1", "body",
        ],
        b"",
        false,
    );
    let ok = run(
        dir,
        &[
            "verify", "-s", "a", "-s", "b", "-S", "indexed", "--length", "1", "body",
        ],
        b"",
        true,
    );
    assert_eq!(ok.stderr, b"Verified requested range with \"b\"\n");
}

#[test]
fn verify_publishes_only_the_verified_bytes_from_a_pipe() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let key = actual_trash::SecretKey::generate_signing_only().unwrap();
    let mut data: Vec<_> = (0..=255u8).cycle().take((9 << 20) + 1).collect();
    fs::write(dir.join("pub"), key.public_key_set().unwrap().encode()).unwrap();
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
        let empty = run(dir, &[args, &["-o", ""]].concat(), b"", false);
        assert!(
            !String::from_utf8_lossy(&empty.stderr).contains("missing"),
            "{args:?}: {}",
            String::from_utf8_lossy(&empty.stderr)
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
        &[
            "keygen",
            "--passphrase-file",
            "missing.pw",
            "-o",
            "missing/new.key",
        ],
        b"",
        false,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("new.key") && !stderr.contains("missing.pw"));
}

#[test]
fn invalid_keys_identify_the_failing_path() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let mut bad_key = fs::read(dir.join("pub")).unwrap();
    // Nonzero discarded bits in the final base64 digit (31,442 raw bytes -> 2 mod 3).
    bad_key[PUB_1_LEN - 1] = if bad_key[PUB_1_LEN - 1] == b'B' {
        b'D'
    } else {
        b'B'
    };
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

    // Malformed secret key files fail before reading the passphrase.
    let wrong_file = run(
        dir,
        &["public-key", "-i", "pub", "--passphrase-file", "missing.pw"],
        b"",
        false,
    );
    assert_eq!(
        wrong_file.stderr,
        b"actual-trash: \"pub\": could not unlock secret key. Check the key file and passphrase\n"
    );
}

#[test]
fn encrypt_to_self_alone_and_with_other_recipients() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let bob = active_key();
    fs::write(dir.join("bob.pub"), bob.public_key_set().unwrap().encode()).unwrap();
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
    let sender = actual_trash::PublicKeySet::decode(&fs::read(dir.join("pub")).unwrap()).unwrap();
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
    let pk = active_key().public_key_set().unwrap().encode();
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
fn passphrase_file_reads_raw_utf8_up_to_4_kib() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("pw");
    let args = [
        "keygen",
        "--passphrase-file",
        "pw",
        "--memory-kib",
        "32768",
        "--iterations",
        "2",
    ];
    let limit = "é".repeat(actual_trash::MAX_PASSPHRASE_LEN / 2);
    let pw = actual_trash::Passphrase::new(&limit).unwrap();
    for suffix in ["", "\n", "\r\n"] {
        fs::write(&path, format!("{limit}{suffix}")).unwrap();
        let stored = run(tmp.path(), &args, b"", true).stdout;
        actual_trash::SecretKey::decrypt(&stored, &pw).unwrap();
    }

    // Embedded newlines and lone trailing CR are preserved.
    fs::write(&path, "first\nsecond\r\n").unwrap();
    let stored = run(tmp.path(), &args, b"", true).stdout;
    actual_trash::SecretKey::decrypt(
        &stored,
        &actual_trash::Passphrase::new("first\nsecond").unwrap(),
    )
    .unwrap();
    fs::write(&path, "keep-cr\r").unwrap();
    let stored = run(tmp.path(), &args, b"", true).stdout;
    actual_trash::SecretKey::decrypt(
        &stored,
        &actual_trash::Passphrase::new("keep-cr\r").unwrap(),
    )
    .unwrap();

    // Lone trailing CR does not get stripped, so 4096 + '\r' exceeds 4 KiB.
    for oversized in [
        format!("{limit}\r"),
        format!("{limit}x"),
        format!("{limit}x\n"),
        format!("{limit}x\r\n"),
        format!("{limit}xxx"),
    ] {
        fs::write(&path, oversized).unwrap();
        let result = run(tmp.path(), &args, b"", false);
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("4 KiB"));
    }
}

#[test]
fn rejects_empty_bom_and_invalid_utf8_passphrases() {
    let tmp = tempfile::tempdir().unwrap();
    for pw in [b"\n".as_slice(), b"\xef\xbb\xbfpass", b"\xff"] {
        let result = run(tmp.path(), &["keygen", "--passphrase-file", "-"], pw, false);
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("\"-\": "),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

#[test]
fn key_file_and_passphrase_limits_precede_output_publication() {
    use actual_trash::{Argon2Params, MAX_PASSPHRASE_LEN, Passphrase};

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let line = "x".repeat(MAX_PASSPHRASE_LEN);
    let password = Passphrase::new(&line).unwrap();
    let key = active_seeded_key(1);
    let stored = key
        .encrypt_with_params(&password, Argon2Params::new(32768, 2, 1).unwrap())
        .unwrap();
    let public = key.public_key_set().unwrap().encode();
    assert_eq!(stored.len(), STORED_1_LEN);
    assert_eq!(public.len(), PUB_1_LEN);
    fs::write(dir.join("pw"), format!("{line}\r\n")).unwrap();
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
        b"actual-trash: \"pw\": passphrase exceeds 4 KiB\n"
    );
    assert!(bad.stdout.is_empty());
    assert!(!dir.join("message").exists());
    fs::write(dir.join("pw"), format!("{line}\r\n")).unwrap();
    let good = run(dir, &args, b"data", true);
    assert_eq!(good.status.code(), Some(0));
    assert!(good.stderr.is_empty() && good.stdout.is_empty());
    let message = fs::read(dir.join("message")).unwrap();
    let mut out = Vec::new();
    let sender = key.identity();
    actual_trash::decrypt(&[key], &[sender], message.as_slice(), &mut out).unwrap();
    assert_eq!(out, b"data");
}

fn keypair_dir() -> tempfile::TempDir {
    const PASSWORD: &str = "password";
    static PAIR: LazyLock<(String, String)> = LazyLock::new(|| {
        let key = active_key();
        let pw = actual_trash::Passphrase::new(PASSWORD).unwrap();
        let params = actual_trash::Argon2Params::new(32768, 2, 1).unwrap();
        let encrypted = key.encrypt_with_params(&pw, params).unwrap();
        (
            format!("{encrypted}\n"),
            format!("{}\n", key.public_key_set().unwrap()),
        )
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
fn ranges_are_exact_and_require_authentication_of_the_requested_chunk() {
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
    for flags in [
        ["--offset", "11"].as_slice(),
        &["--offset", "1", "--length", "18446744073709551615"],
    ] {
        let rejected = extract(flags, false);
        assert!(rejected.stdout.is_empty());
        assert_eq!(
            rejected.stderr,
            b"actual-trash: file size, encrypted message size or byte range out of bounds\n"
        );
    }
    for flags in [["--check", "--length", "1"], ["--check", "--offset", "0"]] {
        let rejected = run(dir, &[args.as_slice(), &flags].concat(), b"", false);
        assert_eq!(rejected.status.code(), Some(2));
        assert!(rejected.stdout.is_empty());
    }
    msg[HEADER_1 + body.len() - 1] ^= 1;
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
    let chunk = actual_trash::CHUNK_SIZE;
    let body: Vec<_> = (0..=250u8).cycle().take(chunk + 17).collect();
    encrypt(dir, &body);

    for offset in [0, chunk - 1, chunk, chunk + 1, body.len() - 1] {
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
fn range_output_spans_partial_and_full_chunks() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let chunk = actual_trash::CHUNK_SIZE;
    let body: Vec<_> = (0..=250u8).cycle().take(2 * chunk + 17).collect();
    encrypt(dir, &body);
    let offset = chunk - 3;
    let length = chunk + 6;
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
fn range_commands_publish_only_after_the_last_requested_unit_verifies() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let chunk = actual_trash::CHUNK_SIZE;
    let body: Vec<_> = (0..=250u8).cycle().take(chunk + 7).collect();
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
    let invalid = "file size, encrypted message size or byte range out of bounds";
    let past_end_arg = (chunk + 8).to_string();
    let end_arg = (chunk + 7).to_string();
    let chunk_arg = chunk.to_string();
    let cross_arg = (chunk - 3).to_string();
    for (command, path, past_end, too_long, rejected, verified) in [
        (
            DECRYPT.as_slice(),
            "message",
            invalid,
            invalid,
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
        for (start, len, reason) in [
            (past_end_arg.as_str(), "0", past_end),
            (chunk_arg.as_str(), "8", too_long),
        ] {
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
        let empty = extract(&end_arg, "0", "empty", true);
        assert_eq!(empty.stderr, format!("{verified}\n").as_bytes());
        assert_eq!(fs::read(dir.join("empty")).unwrap(), b"");
        fs::remove_file(dir.join("empty")).unwrap();

        // The first three bytes pass before the next chunk/leaf fails.
        let mut bytes = fs::read(dir.join(path)).unwrap();
        let corrupt = if path == "message" {
            HEADER_1 + chunk + 3 * SUBTREE_CERT_SIZE + CHUNK_HEADER_SIZE + 7 - 1
        } else {
            bytes.len() - 1
        };
        bytes[corrupt] ^= 1;
        fs::write(dir.join(path), &bytes).unwrap();
        let count = fs::read_dir(dir).unwrap().count();
        let bad = extract(&cross_arg, "4", "out", false);
        assert_eq!(bad.status.code(), Some(1));
        assert_eq!(bad.stderr, format!("actual-trash: {rejected}\n").as_bytes());
        assert_eq!(fs::read_dir(dir).unwrap().count(), count);
        bytes[corrupt] ^= 1;
        fs::write(dir.join(path), &bytes).unwrap();
        let ok = extract(&cross_arg, "4", "out", true);
        assert_eq!(ok.status.code(), Some(0));
        assert_eq!(ok.stderr, format!("{verified}\n").as_bytes());
        assert_eq!(
            fs::read(dir.join("out")).unwrap(),
            &body[chunk - 3..chunk + 1]
        );
        fs::remove_file(dir.join("out")).unwrap();
    }
}

#[test]
fn streaming_encryption_and_plaintext_output_across_multiple_chunks() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let body = vec![7; actual_trash::CHUNK_SIZE + 17];
    let enc = run(
        dir,
        &[ENCRYPT.as_slice(), &["-o", "-"]].concat(),
        &body,
        true,
    );
    let message = enc.stdout;
    let unpadded = (HEADER_1
        + actual_trash::CHUNK_SIZE
        + 3 * SUBTREE_CERT_SIZE
        + CHUNK_HEADER_SIZE
        + 17
        + TRAILER_SIZE) as u64;
    assert_eq!(
        message.len() as u64,
        unpadded + actual_trash::PaddingPolicy::Padme.extra(unpadded)
    );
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
        &["verify", "-s", "-", "-S", "-", "body"],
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

#[test]
fn trailing_slash_output_is_rejected_before_opening_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    for bad_out in ["nonexistent/", "nonexistent/."] {
        for args in [
            ["keygen", "--passphrase-file", "missing"].as_slice(),
            &["public-key", "-i", "key", "--passphrase-file", "missing"],
            &ENCRYPT,
            &DECRYPT,
            &["sign", "-i", "key", "--passphrase-file", "missing"],
            &["verify", "-s", "missing", "-S", "sig"],
        ] {
            let result = run(dir, &[args, &["-o", bad_out]].concat(), b"", false);
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert!(
                stderr.contains(bad_out) && !stderr.contains("missing"),
                "{args:?} -o {bad_out}: {stderr}"
            );
        }
    }
}

#[test]
fn directory_input_is_rejected_before_reading_the_passphrase() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    fs::create_dir(dir.join("input_dir")).unwrap();
    for args in [
        ["sign", "-i", "key"].as_slice(),
        &["encrypt", "-i", "key", "-r", "pub", "-o", "message"],
        &["decrypt", "-i", "key", "-s", "pub", "-o", "plain"],
        &[
            "decrypt", "-i", "key", "-s", "pub", "--offset", "0", "-o", "plain",
        ],
    ] {
        let args = [args, &["--passphrase-file", "missing.pw", "input_dir"]].concat();
        let bad = run(dir, &args, b"", false);
        let stderr = String::from_utf8_lossy(&bad.stderr);
        assert!(
            stderr.contains("input_dir") && !stderr.contains("missing.pw"),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn duplicate_identities_decrypt_once_and_report_first_path() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    encrypt(dir, b"hello");
    let key = fs::read_to_string(dir.join("key")).unwrap();
    fs::write(dir.join("key_copy"), format!("{}\n", key.trim_end())).unwrap();

    let result = run(
        dir,
        &[
            "decrypt",
            "-i",
            "key",
            "-i",
            "key_copy",
            "-s",
            "pub",
            "--passphrase-file",
            "pw",
            "-o",
            "-",
            "message",
        ],
        b"",
        true,
    );
    assert_eq!(result.stdout, b"hello");
    assert_eq!(
        String::from_utf8_lossy(&result.stderr),
        "Verified message from \"pub\" for \"key\"\n"
    );

    // Invalid second identity still fails before reading the passphrase.
    fs::write(dir.join("bad.key"), "not-a-key").unwrap();
    let bad = run(
        dir,
        &[
            "decrypt",
            "-i",
            "key",
            "-i",
            "bad.key",
            "-s",
            "pub",
            "--passphrase-file",
            "missing.pw",
            "-o",
            "-",
            "message",
        ],
        b"",
        false,
    );
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("bad.key") && !stderr.contains("missing.pw"));
}

#[test]
#[cfg(unix)]
fn output_permissions_follow_umask_except_keygen() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("pw"), "passphrase\n").unwrap();
    fs::write(dir.join("body"), b"contents").unwrap();

    let run_with_umask = |umask: &str, args: &[&str]| {
        let mut cmd = Command::new("sh");
        cmd.current_dir(dir)
            .args(["-c", &format!("umask {umask} && \"$@\""), "--"])
            .arg(env!("CARGO_BIN_EXE_actual-trash"))
            .args(args);
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "umask {umask} {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    let mode = |name: &str| fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777;

    run_with_umask(
        "022",
        &[
            "keygen",
            "--passphrase-file",
            "pw",
            "--memory-kib",
            "32768",
            "--iterations",
            "2",
            "-o",
            "alice.key",
        ],
    );
    assert_eq!(mode("alice.key"), 0o600);

    run_with_umask(
        "022",
        &[
            "public-key",
            "-i",
            "alice.key",
            "--passphrase-file",
            "pw",
            "-o",
            "alice.pub",
        ],
    );
    assert_eq!(mode("alice.pub"), 0o644);

    run_with_umask(
        "027",
        &[
            "encrypt",
            "-i",
            "alice.key",
            "--passphrase-file",
            "pw",
            "-r",
            "alice.pub",
            "-o",
            "msg.at",
            "body",
        ],
    );
    assert_eq!(mode("msg.at"), 0o640);

    run_with_umask(
        "022",
        &[
            "decrypt",
            "-i",
            "alice.key",
            "-s",
            "alice.pub",
            "--passphrase-file",
            "pw",
            "-o",
            "plain.txt",
            "msg.at",
        ],
    );
    assert_eq!(mode("plain.txt"), 0o644);

    run_with_umask(
        "077",
        &[
            "sign",
            "-i",
            "alice.key",
            "--passphrase-file",
            "pw",
            "-o",
            "body.sig",
            "body",
        ],
    );
    assert_eq!(mode("body.sig"), 0o600);

    run_with_umask(
        "022",
        &[
            "verify",
            "-s",
            "alice.pub",
            "-S",
            "body.sig",
            "-o",
            "verified.txt",
            "body",
        ],
    );
    assert_eq!(mode("verified.txt"), 0o644);
}

#[test]
fn encrypt_padding_options_and_validation() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let body = b"Hello, Bob.";
    let unpadded_empty = HEADER_1 as u64;
    let unpadded_body = (HEADER_1 + body.len()) as u64;

    // Default uses Padmé (32,768 bytes for empty 1-recipient message).
    let default_empty = run(dir, &[ENCRYPT.as_slice(), &["-o", "-"]].concat(), b"", true).stdout;
    assert_eq!(default_empty.len() as u64, 32_768);
    assert_eq!(
        default_empty.len() as u64,
        unpadded_empty + actual_trash::PaddingPolicy::Padme.extra(unpadded_empty)
    );

    let padme_body = unpadded_body + actual_trash::PaddingPolicy::Padme.extra(unpadded_body);
    for (flags, expected_len) in [
        (&[][..], padme_body),
        (&["--pad", "padme"], padme_body),
        (&["--pad", "none"], unpadded_body),
        (&["--pad", "0"], unpadded_body),
        (&["--pad", "100"], unpadded_body + 100),
    ] {
        let args = [ENCRYPT.as_slice(), flags, &["-o", "-"]].concat();
        let message = run(dir, &args, body, true).stdout;
        assert_eq!(message.len() as u64, expected_len, "{flags:?}");

        let dec = run(
            dir,
            &[DECRYPT.as_slice(), &["-o", "-"]].concat(),
            &message,
            true,
        );
        assert_eq!(dec.stdout, body);

        let check = run(
            dir,
            &[DECRYPT.as_slice(), &["--check"]].concat(),
            &message,
            true,
        );
        assert_eq!(
            check.stderr,
            b"Verified message from \"pub\" for \"key\"\nOriginal file size: 11 bytes\n"
        );
    }

    // Corrupting a trailing Padmé padding byte fails full verification/decryption
    // while range decryption skips padding.
    let mut padded = run(
        dir,
        &[ENCRYPT.as_slice(), &["-o", "-"]].concat(),
        body,
        true,
    )
    .stdout;
    assert!(padded.len() as u64 > unpadded_body);
    *padded.last_mut().unwrap() ^= 1;
    fs::write(dir.join("bad_pad"), &padded).unwrap();
    let check = run(
        dir,
        &[DECRYPT.as_slice(), &["--check", "bad_pad"]].concat(),
        b"",
        false,
    );
    assert_eq!(check.stderr, b"actual-trash: message rejected\n");
    let staged = run(
        dir,
        &[DECRYPT.as_slice(), &["-o", "out", "bad_pad"]].concat(),
        b"",
        false,
    );
    assert!(staged.stdout.is_empty());
    assert!(!dir.join("out").exists());
    let streamed = run(
        dir,
        &[DECRYPT.as_slice(), &["-o", "-", "bad_pad"]].concat(),
        b"",
        false,
    );
    assert_eq!(streamed.stdout, body);
    let range = run(
        dir,
        &[
            DECRYPT.as_slice(),
            &["--offset", "7", "--length", "3", "-o", "-", "bad_pad"],
        ]
        .concat(),
        b"",
        true,
    );
    assert_eq!(range.stdout, b"Bob");

    // Invalid --pad syntax fails at argument parsing (exit code 2).
    for bad in ["invalid", "--pad=-1", "+5", "18446744073709551616"] {
        let flags: Vec<&str> = if bad.starts_with("--") {
            vec![bad, "-o", "nope"]
        } else {
            vec!["--pad", bad, "-o", "nope"]
        };
        let result = run(dir, &[ENCRYPT.as_slice(), &flags].concat(), b"", false);
        assert_eq!(result.status.code(), Some(2), "{bad}");
        assert!(!dir.join("nope").exists());
    }

    // Out-of-bounds byte counts fail before reading the passphrase or creating output.
    let too_big = actual_trash::MAX_MESSAGE_LEN.to_string();
    let bad = run(
        dir,
        &[
            "encrypt",
            "-i",
            "key",
            "--passphrase-file",
            "missing.pw",
            "-r",
            "pub",
            "--pad",
            &too_big,
            "-o",
            "nope",
        ],
        b"",
        false,
    );
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(
        bad.stderr,
        b"actual-trash: file size, encrypted message size or byte range out of bounds\n"
    );
    assert!(!dir.join("nope").exists());

    // Borderline count (below MAX_MESSAGE_LEN alone, but M + extra > MAX_MESSAGE_LEN)
    // fails cleanly without publishing output.
    let borderline = (actual_trash::MAX_MESSAGE_LEN - 1).to_string();
    let bad = run(
        dir,
        &[ENCRYPT.as_slice(), &["--pad", &borderline, "-o", "nope"]].concat(),
        b"",
        false,
    );
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(
        bad.stderr,
        b"actual-trash: file size, encrypted message size or byte range out of bounds\n"
    );
    assert!(!dir.join("nope").exists());
}

#[test]
fn encrypt_recipient_padding_options_and_validation() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let body = b"Hello, Bob.";
    let header_len = |entries: usize| (PREFIX + entries * RECIPIENT_ENTRY_SIZE) as u64;

    // Explicit dummy count and `none` with one recipient.
    for (flags, entries) in [
        (&["--pad-recipients", "none", "--pad", "none"][..], 1usize),
        (&["--pad-recipients", "0", "--pad", "none"], 1),
        (&["--pad-recipients", "3", "--pad", "none"], 4),
    ] {
        let args = [ENCRYPT.as_slice(), flags, &["-o", "-"]].concat();
        let message = run(dir, &args, body, true).stdout;
        assert_eq!(
            message.len() as u64,
            header_len(entries) + body.len() as u64,
            "{flags:?}"
        );
        let dec = run(
            dir,
            &[DECRYPT.as_slice(), &["-o", "-"]].concat(),
            &message,
            true,
        );
        assert_eq!(dec.stdout, body);
    }

    // With 9 distinct recipients, Padmé (the default) rounds to 10 entries (1 dummy).
    let mut nine_args: Vec<String> = vec![
        "encrypt".into(),
        "-i".into(),
        "key".into(),
        "--passphrase-file".into(),
        "pw".into(),
        "-r".into(),
        "pub".into(),
    ];
    for i in 1..9u8 {
        let pk = active_seeded_key(i).public_key_set().unwrap().encode();
        let name = format!("r{i}.pub");
        fs::write(dir.join(&name), pk).unwrap();
        nine_args.push("-r".into());
        nine_args.push(name);
    }
    let nine_refs: Vec<&str> = nine_args.iter().map(String::as_str).collect();

    let padme_recip = run(
        dir,
        &[nine_refs.as_slice(), &["--pad", "none", "-o", "-"]].concat(),
        body,
        true,
    )
    .stdout;
    assert_eq!(padme_recip.len() as u64, header_len(10) + body.len() as u64);

    let no_pad_recip = run(
        dir,
        &[
            nine_refs.as_slice(),
            &["--pad-recipients", "none", "--pad", "none", "-o", "-"],
        ]
        .concat(),
        body,
        true,
    )
    .stdout;
    assert_eq!(no_pad_recip.len() as u64, header_len(9) + body.len() as u64);

    let both_default = run(
        dir,
        &[nine_refs.as_slice(), &["-o", "-"]].concat(),
        body,
        true,
    )
    .stdout;
    let unpadded_10 = header_len(10) + body.len() as u64;
    assert_eq!(
        both_default.len() as u64,
        unpadded_10 + actual_trash::PaddingPolicy::Padme.extra(unpadded_10)
    );
    let dec = run(
        dir,
        &[DECRYPT.as_slice(), &["-o", "-"]].concat(),
        &both_default,
        true,
    );
    assert_eq!(dec.stdout, body);

    // Invalid --pad-recipients syntax fails at argument parsing (exit code 2).
    for bad in [
        "invalid",
        "--pad-recipients=-1",
        "+2",
        "18446744073709551616",
    ] {
        let flags: Vec<&str> = if bad.starts_with("--") {
            vec![bad, "-o", "nope"]
        } else {
            vec!["--pad-recipients", bad, "-o", "nope"]
        };
        let result = run(dir, &[ENCRYPT.as_slice(), &flags].concat(), b"", false);
        assert_eq!(result.status.code(), Some(2), "{bad}");
        assert!(!dir.join("nope").exists());
    }

    // Exceeding MAX_RECIPIENTS fails before reading the passphrase or creating output.
    for extra in ["65535", "18446744073709551615"] {
        let bad = run(
            dir,
            &[
                "encrypt",
                "-i",
                "key",
                "--passphrase-file",
                "missing.pw",
                "-r",
                "pub",
                "--pad-recipients",
                extra,
                "-o",
                "nope",
            ],
            b"",
            false,
        );
        assert_eq!(bad.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&bad.stderr).contains("65535"),
            "{}",
            String::from_utf8_lossy(&bad.stderr)
        );
        assert!(!dir.join("nope").exists());
    }

    // Two real recipients plus 65534 dummies (65536 total) also fails before unlocking.
    let bad = run(
        dir,
        &[
            "encrypt",
            "-i",
            "key",
            "--passphrase-file",
            "missing.pw",
            "-r",
            "pub",
            "--to-self",
            "--pad-recipients",
            "65534",
            "-o",
            "nope",
        ],
        b"",
        false,
    );
    assert_eq!(bad.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("65535"),
        "{}",
        String::from_utf8_lossy(&bad.stderr)
    );
    assert!(!dir.join("nope").exists());

    // --max-recipients rejects invalid values before unlocking, and enforces s <= max_recipients
    // across decrypt, --check, and range reads.
    for bad_max in ["0", "65536", "-1", "+1", "abc"] {
        let bad = run(
            dir,
            &[
                "decrypt",
                "--check",
                "-i",
                "key",
                "--passphrase-file",
                "missing.pw",
                "-s",
                "pub",
                "--max-recipients",
                bad_max,
                "padded-recips.at",
            ],
            b"",
            false,
        );
        assert_eq!(bad.status.code(), Some(2), "{bad_max}");
    }

    run(
        dir,
        &[
            "encrypt",
            "-i",
            "key",
            "--passphrase-file",
            "pw",
            "-r",
            "pub",
            "--pad-recipients",
            "3",
            "--pad",
            "none",
            "-o",
            "four-recips.at",
        ],
        b"four slots",
        true,
    );

    run(
        dir,
        &[
            "decrypt",
            "--check",
            "-i",
            "key",
            "--passphrase-file",
            "pw",
            "-s",
            "pub",
            "--max-recipients",
            "4",
            "four-recips.at",
        ],
        b"",
        true,
    );

    let ok_dec = run(
        dir,
        &[
            "decrypt",
            "-i",
            "key",
            "--passphrase-file",
            "pw",
            "-s",
            "pub",
            "--max-recipients",
            "4",
            "-o",
            "-",
            "four-recips.at",
        ],
        b"",
        true,
    );
    assert_eq!(ok_dec.stdout, b"four slots");

    let ok_range = run(
        dir,
        &[
            "decrypt",
            "-i",
            "key",
            "--passphrase-file",
            "pw",
            "-s",
            "pub",
            "--max-recipients",
            "4",
            "--offset",
            "5",
            "--length",
            "5",
            "-o",
            "-",
            "four-recips.at",
        ],
        b"",
        true,
    );
    assert_eq!(ok_range.stdout, b"slots");

    for extra_args in [
        vec!["--check"],
        vec!["-o", "rejected-max.txt"],
        vec!["--offset", "0", "--length", "4", "-o", "rejected-range.txt"],
    ] {
        let mut args = vec![
            "decrypt",
            "-i",
            "key",
            "--passphrase-file",
            "pw",
            "-s",
            "pub",
            "--max-recipients",
            "3",
        ];
        args.extend(extra_args);
        args.push("four-recips.at");
        let rejected = run(dir, &args, b"", false);
        assert_eq!(rejected.status.code(), Some(1), "{args:?}");
        assert!(
            String::from_utf8_lossy(&rejected.stderr).contains("message rejected"),
            "{}",
            String::from_utf8_lossy(&rejected.stderr)
        );
    }
    assert!(!dir.join("rejected-max.txt").exists());
    assert!(!dir.join("rejected-range.txt").exists());
}

#[test]
fn encrypt_rejects_expired_and_signing_only_public_keys_while_verify_accepts_them() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let signing_only = actual_trash::SecretKey::generate_signing_only().unwrap();
    let mut expired = actual_trash::SecretKey::generate_signing_only().unwrap();
    expired.add_kem_key(1, 2).unwrap();

    fs::write(
        dir.join("signing_only.pub"),
        signing_only.public_key_set().unwrap().encode(),
    )
    .unwrap();
    fs::write(
        dir.join("expired.pub"),
        expired.public_key_set().unwrap().encode(),
    )
    .unwrap();

    for pub_file in ["signing_only.pub", "expired.pub"] {
        let bad = run(
            dir,
            &[
                "encrypt",
                "-i",
                "key",
                "--passphrase-file",
                "pw",
                "-r",
                pub_file,
                "-o",
                "nope",
            ],
            b"secret",
            false,
        );
        assert_eq!(
            bad.stderr,
            format!("actual-trash: {pub_file:?}: public key set has no active encryption keys\n")
                .as_bytes()
        );
        assert!(!dir.join("nope").exists());
    }

    // Detached signatures from both signing-only and expired-KEM keys verify cleanly.
    let body = b"signed payload";
    fs::write(dir.join("body"), body).unwrap();
    for (key, pub_file, sig_file) in [
        (&signing_only, "signing_only.pub", "signing_only.sig"),
        (&expired, "expired.pub", "expired.sig"),
    ] {
        fs::write(dir.join(sig_file), key.sign(body.as_slice()).unwrap()).unwrap();
        run(
            dir,
            &["verify", "-s", pub_file, "-S", sig_file, "body"],
            b"",
            true,
        );
    }
}
