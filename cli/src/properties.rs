use std::path::{Path, PathBuf};

use actual_trash::{MAX_PASSPHRASE_LEN, Passphrase};
use proptest::prelude::*;
use zeroize::Zeroizing;

use crate::{args::DecryptArgs, io::check_stdin, keys::parse_passphrase_bytes};

fn proptest_config(default_cases: u32, source_file: &'static str) -> proptest::test_runner::Config {
    let mut config = proptest::test_runner::Config::with_source_file(source_file);
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = default_cases;
    }
    config
}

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

fn passphrase_candidates() -> impl Strategy<Value = Vec<u8>> {
    const SUFFIXES: [&[u8]; 6] = [b"", b"\n", b"\r", b"\r\n", b"\r\r\n", b"\n\n"];
    let suffix = prop::sample::select(&SUFFIXES[..]);
    let raw = prop::collection::vec(any::<u8>(), 0..=32);
    let near_limit = (
        prop::sample::select(
            &[
                MAX_PASSPHRASE_LEN - 1,
                MAX_PASSPHRASE_LEN,
                MAX_PASSPHRASE_LEN + 1,
            ][..],
        ),
        suffix.clone(),
    )
        .prop_map(|(len, sfx)| {
            let mut v = vec![b'a'; len];
            v.extend_from_slice(sfx);
            v
        });
    let with_bom = (raw.clone(), suffix.clone()).prop_map(|(body, sfx)| {
        let mut v = b"\xef\xbb\xbf".to_vec();
        v.extend_from_slice(&body);
        v.extend_from_slice(sfx);
        v
    });
    let with_suffix = (raw.clone(), suffix).prop_map(|(mut body, sfx)| {
        body.extend_from_slice(sfx);
        body
    });
    prop_oneof![raw, near_limit, with_bom, with_suffix]
}

#[test]
fn passphrase_bytes_match_spec_model() {
    proptest!(
        proptest_config(64, file!()),
        |(candidate in passphrase_candidates())| {
            check_passphrase_model(&candidate);
        }
    );
}

#[test]
fn stdin_rule_allows_at_most_one_dash() {
    const PATHS: [&str; 6] = ["-", "-/", "-/.", "file", "", "--"];
    let paths = prop::collection::vec(
        prop::sample::select(&PATHS[..]).prop_map(PathBuf::from),
        0..=6,
    );
    proptest!(proptest_config(64, file!()), |(paths in paths)| {
        let dash_count = paths.iter().filter(|p| p.as_os_str() == "-").count();
        assert_eq!(check_stdin(paths.iter()).is_ok(), dash_count <= 1);
    });
}

#[test]
fn decrypt_range_bounds_are_overflow_safe() {
    let bound = || {
        prop_oneof![
            prop::sample::select(&[0u64, 1, 9, 10, 11, u64::MAX - 1, u64::MAX][..]),
            any::<u64>(),
        ]
    };
    let inputs = (
        bound(),
        bound(),
        prop_oneof![Just(None), bound().prop_map(Some)],
    );
    proptest!(
        proptest_config(64, file!()),
        |((file_size, offset, length) in inputs)| {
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
        }
    );
}
