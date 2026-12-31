//! Parser checks only. Never open paths, contact servers or run parsed commands.
use crate::{
    args::{Attachment, Cli, Command, Identities, Provider, Range},
    config::Config,
};
use clap::Parser;
use std::path::Path;

pub fn arguments(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let argv = std::iter::once("actual-trash").chain(text.split('\0'));
    if let Ok(args) = Cli::try_parse_from(argv) {
        if let Command::Decrypt { senders, .. } | Command::Authenticate { senders, .. } =
            &args.command
        {
            assert!(!senders.no_senders || senders.sender.is_empty());
        }
        match args.command {
            Command::Sync {
                contacts,
                owner,
                contact,
                ..
            } => {
                assert!(
                    usize::from(contacts)
                        + usize::from(owner.is_some())
                        + usize::from(contact.is_some())
                        <= 1
                );
            }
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

/// Exercise complete token selectors even when mutations cannot reach a subcommand.
pub fn token_selector(serial: u32, slot: Option<u8>, generate: bool) {
    let op = if generate { "generate" } else { "attach" };
    let number = serial.to_string();
    let mut args = vec![
        "actual-trash",
        "identity",
        op,
        "yubikey",
        "--serial",
        &number,
    ];
    let hex = slot.map(|value| format!("{value:02X}"));
    if let Some(value) = &hex {
        args.extend(["--slot", value]);
    }
    let parsed = Cli::try_parse_from(args);
    let expected = slot.unwrap_or(0x9c);
    if serial == 0 || !matches!(expected, 0x82..=0x95 | 0x9a | 0x9c..=0x9e) {
        assert!(parsed.is_err());
        return;
    }
    let token = match parsed.unwrap().command {
        Command::Identity(Identities::Generate {
            hardware: Some(Provider::YubiKey(token)),
        }) if generate => token,
        Command::Identity(Identities::Attach {
            key: Attachment::YubiKey(token),
        }) if !generate => token,
        _ => panic!("unexpected hardware selection"),
    };
    assert_eq!(token.serial.get(), serial);
    assert_eq!(token.slot, expected);
}

pub fn config(data: &[u8]) {
    let raw = String::from_utf8_lossy(data);
    if let Ok(profile) = Config::parse(&raw) {
        assert_ne!(profile.store, Path::new(""));
        assert!(!profile.directories.is_empty());
        assert_ne!(profile.ca.as_deref(), Some(Path::new("")));
    }
    // Inject a quoted path into an otherwise valid document to exercise
    // escapes, duplicate keys, table boundaries and unknown settings.
    let text = format!(
        "store = \"{raw}\"\nca='roots'\nstale_after_seconds=42\nthreshold=1\nwitnesses=['w.vk']\ndirectories=['https://directory.test']\n[log]\nurl='https://log.test'\nkey='log.vk'\n"
    );
    if let Ok(profile) = Config::parse(&text) {
        assert_eq!(profile.stale_after_seconds, 42);
        assert_eq!(profile.ca.as_deref(), Some(Path::new("roots")));
        assert!(Config::parse(&format!("{text}unknown_setting=true\n")).is_err());
    }
}
