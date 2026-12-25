use super::{encrypt, fs, keypair_dir, run};
use proptest::prelude::*;

#[path = "../../../tests/support/proptest.rs"]
mod proptest_support;
use proptest_support::proptest_config;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Input {
    File,
    Pipe,
    Conflict,
}
use Input::*;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Action {
    Decrypt,
    DecryptCheck,
    Verify,
}

type CliInput = (Action, Input, bool, bool, bool, Option<u64>, Option<u64>);

fn cli_inputs() -> impl Strategy<Value = CliInput> {
    let action = prop_oneof![
        Just(Action::Decrypt),
        Just(Action::DecryptCheck),
        Just(Action::Verify),
    ];
    let input = prop_oneof![3 => Just(File), 1 => Just(Pipe), 1 => Just(Conflict)];
    let bound = || {
        prop::sample::select(
            &[
                None,
                None,
                Some(0),
                Some(2),
                Some(9),
                Some(10),
                Some(11),
                Some(u64::MAX),
            ][..],
        )
    };
    (
        action,
        input,
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        bound(),
        bound(),
    )
}

struct CliFixture {
    _tmp: tempfile::TempDir,
    dir: std::path::PathBuf,
    alice_hex: String,
    body: &'static [u8],
    message: Vec<u8>,
}

fn cli_fixture() -> CliFixture {
    let (tmp, alice_hex) = keypair_dir();
    let dir = tmp.path().to_path_buf();
    let body = b"0123456789".as_slice();
    fs::write(dir.join("body"), body).unwrap();
    encrypt(&dir, body);
    let message = fs::read(dir.join("message")).unwrap();
    run(
        &dir,
        &[
            "--keyring",
            "data/keyring",
            "export",
            "--passphrase-file",
            "pw",
            "-o",
            "alice.pub",
        ],
        b"",
        true,
    );
    run(
        &dir,
        &[
            "--keyring",
            "data/keyring",
            "sign",
            "--passphrase-file",
            "pw",
            "--indexed",
            "-o",
            "index",
            "body",
        ],
        b"",
        true,
    );
    run(
        &dir,
        &[
            "--keyring",
            "data/keyring",
            "sign",
            "--passphrase-file",
            "pw",
            "-o",
            "flat",
            "body",
        ],
        b"",
        true,
    );
    CliFixture {
        _tmp: tmp,
        dir,
        alice_hex,
        body,
        message,
    }
}

fn check_cli(fixture: &CliFixture, case: CliInput) {
    let (action, input, named, indexed, quiet, offset, length) = case;
    let dir = fixture.dir.as_path();
    let body = fixture.body;
    let message = &fixture.message;
    let verify = action == Action::Verify;
    let check_mode = action == Action::DecryptCheck;
    // `--check` conflicts with `--offset`/`--length` and `-o` at the clap level.
    let (offset, length, named) = if check_mode {
        (None, None, false)
    } else {
        (offset, length, named)
    };

    let mut args = if verify {
        let sig = if indexed { "index" } else { "flat" };
        let key_arg = if input == Conflict { "-" } else { "alice.pub" };
        vec!["verify", "-k", key_arg, "-S", sig]
    } else {
        let pw_arg = if input == Conflict { "-" } else { "pw" };
        vec![
            "--keyring",
            "data/keyring",
            "decrypt",
            "--passphrase-file",
            pw_arg,
        ]
    };
    if check_mode {
        args.push("--check");
    }
    if quiet {
        args.push("--quiet");
    }
    let path = if verify { "body" } else { "message" };
    args.push(if input == File { path } else { "-" });
    let start = offset.unwrap_or(0);
    let size = body.len() as u64;
    let remaining = size.saturating_sub(start);
    let len = length.unwrap_or(remaining);
    let start_arg = start.to_string();
    let len_arg = len.to_string();
    if offset.is_some() {
        args.extend(["--offset", &start_arg]);
    }
    if length.is_some() {
        args.extend(["--length", &len_arg]);
    }
    if named {
        args.extend(["-o", "out"]);
    } else if !verify && !check_mode {
        args.extend(["-o", "-"]);
    }

    let range = offset.is_some() || length.is_some();
    let error = if input == Conflict {
        Some("only one input can use stdin".to_owned())
    } else if range && input == Pipe {
        Some("\"-\": --offset and --length require a seekable input file".to_owned())
    } else if verify && range && !indexed {
        Some("signature verification failed".to_owned())
    } else if start > size || len > remaining {
        Some("file size, encrypted message size or byte range out of bounds".to_owned())
    } else {
        None
    };
    let stdin = if input == Pipe && error.is_none() {
        if verify { body } else { message }
    } else {
        &[][..]
    };
    let result = run(dir, &args, stdin, error.is_none());
    let out = dir.join("out");
    if let Some(error) = error {
        assert_eq!(result.status.code(), Some(1));
        assert_eq!(result.stderr, format!("actual-trash: {error}\n").as_bytes());
        assert!(result.stdout.is_empty());
        assert!(!out.exists());
        return;
    }
    let diagnostic = if quiet {
        String::new()
    } else if check_mode {
        "Verified message from alice for alice\nOriginal file size: 10 bytes\n".to_owned()
    } else {
        match (verify, range) {
            (true, true) => format!("Verified requested range with {}\n", fixture.alice_hex),
            (true, false) => format!("Verified signature with {}\n", fixture.alice_hex),
            (false, true) => "Verified requested range from alice for alice\n".to_owned(),
            (false, false) => "Verified message from alice for alice\n".to_owned(),
        }
    };
    assert_eq!(result.stderr, diagnostic.as_bytes());
    let expected = &body[start as usize..(start + len) as usize];
    if named {
        assert!(result.stdout.is_empty());
        assert_eq!(fs::read(&out).unwrap(), expected);
        fs::remove_file(out).unwrap();
    } else {
        assert!(!out.exists());
        assert_eq!(
            result.stdout,
            if verify || check_mode { &[] } else { expected }
        );
    }
}

#[test]
fn range_options_and_publication_boundaries() {
    let fixture = cli_fixture();
    for action in [Action::Decrypt, Action::DecryptCheck, Action::Verify] {
        check_cli(&fixture, (action, Pipe, false, true, false, None, None));
        check_cli(&fixture, (action, File, false, true, true, None, None));
    }
    for action in [Action::Decrypt, Action::Verify] {
        check_cli(
            &fixture,
            (action, File, true, true, false, Some(3), Some(2)),
        );
        check_cli(
            &fixture,
            (action, File, true, true, true, Some(10), Some(0)),
        );
        check_cli(
            &fixture,
            (action, File, true, true, false, Some(9), Some(2)),
        );
        check_cli(&fixture, (action, Pipe, true, true, false, None, Some(1)));
    }
    check_cli(
        &fixture,
        (Action::Verify, File, true, false, false, Some(0), None),
    );
    check_cli(
        &fixture,
        (Action::Verify, File, true, false, false, None, None),
    );
}

#[test]
fn range_options_and_publication() {
    let fixture = cli_fixture();
    proptest!(proptest_config(64, file!()), |(case in cli_inputs())| {
        check_cli(&fixture, case);
    });
}
