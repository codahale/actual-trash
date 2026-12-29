//! Parser checks only. Never open paths, contact servers or run parsed commands.
use crate::{
    args::{Cli, Command, Range},
    config::Config,
};
use clap::Parser;
use std::path::Path;

pub fn arguments(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let argv = std::iter::once("actual-trash").chain(text.split('\0'));
    if let Ok(args) = Cli::try_parse_from(argv) {
        match args.command {
            Command::Encrypt {
                to, include_self, ..
            } => assert!(include_self || !to.is_empty()),
            Command::Verify {
                range: Some(range), ..
            }
            | Command::Decrypt {
                range: Some(range), ..
            } => {
                let canonical = match range.length {
                    None => range.offset.to_string(),
                    Some(len) => format!("{}:{len}", range.offset),
                };
                assert_eq!(canonical.parse(), Ok(range));
            }
            _ => {}
        }
    }
    let expected_slot = match text.as_bytes() {
        [a, b] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => {
            let n = u8::from_str_radix(&text, 16).unwrap();
            matches!(n, 0x82..=0x95 | 0x9a | 0x9c | 0x9d | 0x9e).then_some(n)
        }
        _ => None,
    };
    assert_eq!(crate::args::slot(&text).ok(), expected_slot);

    // Exercise the range grammar even if argv failed before reaching an option.
    let decimal = |s: &str| {
        if s.is_empty() {
            return None;
        }
        s.bytes().try_fold(0u64, |n, b| {
            let digit = (b as char).to_digit(10)?;
            n.checked_mul(10)?.checked_add(u64::from(digit))
        })
    };
    let expected = match text.split_once(':') {
        None => decimal(&text).map(|offset| Range {
            offset,
            length: None,
        }),
        Some((a, b)) => decimal(a).zip(decimal(b)).map(|(offset, len)| Range {
            offset,
            length: Some(len),
        }),
    };
    assert_eq!(text.parse::<Range>().ok(), expected);
}

pub fn config(data: &[u8]) {
    let raw = String::from_utf8_lossy(data);
    if let Ok(profile) = Config::parse(&raw) {
        assert!(!profile.database.as_os_str().is_empty());
        assert!(!profile.ca.as_os_str().is_empty());
    }
    // Inject a quoted path into an otherwise valid document to exercise
    // escapes, duplicate keys, table boundaries and unknown settings.
    let text = format!(
        "database = \"{raw}\"\nca='roots'\nstale_after_seconds=42\nthreshold=0\n[log]\nurl='https://log.test'\nkey='log.vk'\n"
    );
    if let Ok(profile) = Config::parse(&text) {
        assert_eq!(profile.stale_after_seconds, 42);
        assert_eq!(profile.ca, Path::new("roots"));
        assert!(Config::parse(&format!("{text}unknown_setting=true\n")).is_err());
    }
}
