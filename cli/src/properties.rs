use std::path::PathBuf;

use proptest::prelude::*;

use crate::{args::DecryptArgs, io::check_stdin};

#[path = "../../tests/support/proptest.rs"]
mod proptest_support;
pub(crate) use proptest_support::proptest_config;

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
