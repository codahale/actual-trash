use std::path::{Path, PathBuf};

use actual_trash::{MAX_PASSPHRASE_LEN, Passphrase};
use bolero::{ValueGenerator, one_of, one_value_of, produce, produce_with};
use zeroize::Zeroizing;

use crate::{args::DecryptArgs, io::check_stdin, keys::parse_passphrase_bytes};

#[path = "../../tests/support/short_cases.rs"]
mod short_cases;
use short_cases::short_cases;

fn check_passphrase_model(raw: &[u8]) {
    let mut buf = Zeroizing::new(raw.to_vec());
    let res = parse_passphrase_bytes(Path::new("pw"), &mut buf);

    let expected_ok = if raw.len() > MAX_PASSPHRASE_LEN + 2 {
        false
    } else {
        let trimmed = raw
            .strip_suffix(b"\r\n")
            .or_else(|| raw.strip_suffix(b"\n"))
            .unwrap_or(raw);
        !trimmed.is_empty()
            && trimmed.len() <= MAX_PASSPHRASE_LEN
            && std::str::from_utf8(trimmed).is_ok_and(|s| !s.starts_with('\u{feff}'))
    };
    assert_eq!(res.is_ok(), expected_ok, "raw len={}", raw.len());
    match res {
        Ok(pw) => {
            let trimmed = raw
                .strip_suffix(b"\r\n")
                .or_else(|| raw.strip_suffix(b"\n"))
                .unwrap_or(raw);
            let direct = Passphrase::new(std::str::from_utf8(trimmed).unwrap()).unwrap();
            assert_eq!(pw, direct);
        }
        Err(err) => {
            let msg = err.to_string();
            assert!(msg.starts_with("\"pw\": "), "missing path prefix: {msg}");
        }
    }
}

fn unit_inputs() -> impl ValueGenerator<Output = (u8, u8, u8, u64, u64, Option<u64>, Vec<u8>)> {
    let bound = || {
        one_of((
            one_value_of([0u64, 1, 9, 10, 11, u64::MAX - 1, u64::MAX]),
            produce::<u64>(),
        ))
    };
    (
        0u8..6,
        0u8..6,
        produce::<u8>(),
        bound(),
        bound(),
        one_of((one_value_of([None]), bound().map_gen(Some))),
        produce_with::<Vec<u8>>().len(0..=32),
    )
}

#[test]
fn short_inputs_cover_cli_unit_rules() {
    let cases = short_cases::<4, _>((0u8..6, 0u8..6, produce::<u8>()));
    for mode in 0u8..6 {
        assert!(
            cases.iter().any(|&(m, ..)| m == mode),
            "missing mode {mode}"
        );
        assert!(
            cases.iter().any(|&(_, s, _)| s == mode),
            "missing suffix {mode}"
        );
    }
}

#[test]
fn passphrase_stdin_and_range_rules() {
    const SUFFIXES: [&[u8]; 6] = [b"", b"\n", b"\r", b"\r\n", b"\r\r\n", b"\n\n"];
    const PATHS: [&str; 6] = ["-", "-/", "-/.", "file", "", "--"];

    bolero::check!()
        .with_iterations(64)
        .with_generator(unit_inputs())
        .cloned()
        .for_each(
            |(mode, suffix_i, path_mask, file_size, offset, length, raw)| {
                let suffix = SUFFIXES[usize::from(suffix_i)];
                let candidate: Vec<u8> = match mode {
                    0 => raw.clone(),
                    1 => {
                        let mut v = vec![b'a'; MAX_PASSPHRASE_LEN.saturating_sub(1)];
                        v.extend_from_slice(suffix);
                        v
                    }
                    2 => {
                        let mut v = vec![b'a'; MAX_PASSPHRASE_LEN];
                        v.extend_from_slice(suffix);
                        v
                    }
                    3 => {
                        let mut v = vec![b'a'; MAX_PASSPHRASE_LEN + 1];
                        v.extend_from_slice(suffix);
                        v
                    }
                    4 => {
                        let mut v = b"\xef\xbb\xbf".to_vec();
                        v.extend_from_slice(&raw);
                        v.extend_from_slice(suffix);
                        v
                    }
                    _ => {
                        let mut v = raw.clone();
                        v.extend_from_slice(suffix);
                        v
                    }
                };
                check_passphrase_model(&candidate);

                let paths: Vec<PathBuf> = (0..4)
                    .map(|i| {
                        let idx = usize::from((path_mask >> (i * 2)) & 3);
                        let p = if i == 3 && (mode & 1) == 1 {
                            PATHS[4 + (idx % 2)]
                        } else {
                            PATHS[idx]
                        };
                        PathBuf::from(p)
                    })
                    .collect();
                let dash_count = paths.iter().filter(|p| p.as_os_str() == "-").count();
                assert_eq!(check_stdin(paths.iter()).is_ok(), dash_count <= 1);

                // Decrypt range bounds validation (overflow-safe, distinct out-of-range error §6.2.2).
                let res = DecryptArgs::validate_range_bounds(file_size, offset, length);
                let expected = file_size.checked_sub(offset).and_then(|rem| {
                    let len = length.unwrap_or(rem);
                    (len <= rem).then_some(len)
                });
                match (res, expected) {
                    (Ok(got), Some(want)) => assert_eq!(got, want),
                    (Err(actual_trash::Error::InvalidLength), None) => {}
                    (got, want) => panic!("mismatch: got={got:?}, want={want:?}"),
                }
            },
        );
}
