use super::{DECRYPT, encrypt, fs, keypair_dir, run};
use bolero::{ValueGenerator, one_value_of, produce};

#[path = "../../../tests/support/short_cases.rs"]
mod short_cases;
use short_cases::short_cases;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Input {
    File,
    Pipe,
    Conflict,
}
use Input::*;

type CliInput = (bool, Input, bool, bool, Option<u64>, Option<u64>);

fn cli_inputs() -> impl ValueGenerator<Output = CliInput> {
    let bound = || {
        one_value_of([
            None,
            None,
            Some(0),
            Some(2),
            Some(9),
            Some(10),
            Some(11),
            Some(u64::MAX),
        ])
    };
    (
        produce::<bool>(),
        one_value_of([File, File, File, Pipe, Conflict]),
        produce::<bool>(),
        produce::<bool>(),
        bound(),
        bound(),
    )
}

#[test]
fn short_inputs_cover_commands_and_ranges() {
    let cases = short_cases::<6, _>(cli_inputs());
    for verify in [false, true] {
        for input in [File, Pipe, Conflict] {
            for named in [false, true] {
                assert!(
                    cases.contains(&(verify, input, named, true, None, None)),
                    "missing verify={verify}, input={input:?}, named={named}"
                );
            }
        }
    }
    for indexed in [false, true] {
        assert!(
            cases
                .iter()
                .any(|&(verify, input, _, idx, offset, _)| verify
                    && input == File
                    && idx == indexed
                    && offset.is_some()),
            "missing range verification with indexed={indexed}"
        );
    }
    for bound in [Some(0), Some(10), Some(11), Some(u64::MAX)] {
        assert!(
            cases
                .iter()
                .any(|&(_, input, _, _, offset, _)| input == File && offset == bound),
            "missing offset {bound:?}"
        );
        assert!(
            cases
                .iter()
                .any(|&(_, input, _, _, _, len)| input == File && len == bound),
            "missing length {bound:?}"
        );
    }
}

#[test]
fn range_options_and_publication() {
    let tmp = keypair_dir();
    let dir = tmp.path();
    let body = b"0123456789".as_slice();
    fs::write(dir.join("body"), body).unwrap();
    encrypt(dir, body);
    let message = fs::read(dir.join("message")).unwrap();
    run(
        dir,
        &[
            "sign",
            "-i",
            "key",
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
        dir,
        &[
            "sign",
            "-i",
            "key",
            "--passphrase-file",
            "pw",
            "-o",
            "flat",
            "body",
        ],
        b"",
        true,
    );

    let check = |verify: bool,
                 input: Input,
                 named: bool,
                 indexed: bool,
                 offset: Option<u64>,
                 length: Option<u64>| {
        let mut args = if verify {
            let sig = if indexed { "index" } else { "flat" };
            vec!["verify", "-s", "pub", "-S", sig]
        } else {
            DECRYPT.to_vec()
        };
        if input == Conflict {
            args.extend(["-s", "-"]);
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
        } else if !verify {
            args.extend(["-o", "-"]);
        }

        let range = offset.is_some() || length.is_some();
        let error = if input == Conflict {
            Some("only one input can use stdin".to_owned())
        } else if range && input == Pipe {
            Some("\"-\": --offset and --length require a seekable input file".to_owned())
        } else if verify && range && !indexed {
            Some("signature verification failed".to_owned())
        } else if verify && (start > size || len > remaining) {
            Some("file size, encrypted message size or output position out of bounds".to_owned())
        } else if start > size {
            Some(format!(
                "--offset {start} is past the end of the original file (maximum {size})"
            ))
        } else if len > remaining {
            Some(format!(
                "--length {len} is too large at offset {start} (maximum {remaining})"
            ))
        } else {
            None
        };
        let stdin = if input == Pipe && error.is_none() {
            if verify { body } else { &message }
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
        let diagnostic = match (verify, range) {
            (true, true) => "Verified requested range with \"pub\"\n",
            (true, false) => "Verified signature with \"pub\"\n",
            (false, true) => "Verified requested range from \"pub\" for \"key\"\n",
            (false, false) => "Verified message from \"pub\" for \"key\"\n",
        };
        assert_eq!(result.stderr, diagnostic.as_bytes());
        let expected = &body[start as usize..(start + len) as usize];
        if named {
            assert!(result.stdout.is_empty());
            assert_eq!(fs::read(&out).unwrap(), expected);
            fs::remove_file(out).unwrap();
        } else {
            assert!(!out.exists());
            assert_eq!(result.stdout, if verify { &[] } else { expected });
        }
    };
    for verify in [false, true] {
        check(verify, Pipe, false, true, None, None);
        check(verify, File, true, true, Some(3), Some(2));
        check(verify, File, true, true, Some(10), Some(0));
        check(verify, File, true, true, Some(9), Some(2));
        check(verify, Pipe, true, true, None, Some(1));
    }
    check(true, File, true, false, Some(0), None);
    check(true, File, true, false, None, None);
    bolero::check!()
        .with_iterations(64)
        .with_generator(cli_inputs())
        .cloned()
        .for_each(|(verify, input, named, indexed, offset, length)| {
            check(verify, input, named, indexed, offset, length);
        });
}
