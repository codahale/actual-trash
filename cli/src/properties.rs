#[path = "../../test-support/proptest.rs"]
mod proptest_config;
use crate::{
    Error,
    args::{Cli, Command, Range},
    config::Config,
    files, scenarios,
};
use actual_trash_keys::Identity;
use clap::Parser;
use proptest::prelude::*;
use proptest_config::proptest_config;
use std::fs;

proptest! {
    #![proptest_config(proptest_config(64, file!()))]

    #[test]
    fn argument_boundaries(bytes in prop::collection::vec(any::<u8>(), 0..=512)) {
        scenarios::arguments(&bytes);
    }

    #[test]
    fn token_selector(
        serial in prop_oneof![Just(0), any::<u32>()],
        slot in proptest::option::of(any::<u8>()),
        generate in any::<bool>(),
    ) {
        scenarios::token_selector(serial, slot, generate);
    }

    #[test]
    fn ranges(offset in any::<u64>(), length in proptest::option::of(any::<u64>())) {
        let text = match length {
            Some(len) => format!("{offset}:{len}"),
            None => offset.to_string(),
        };
        scenarios::arguments(text.as_bytes());
        let args = Cli::try_parse_from(["actual-trash", "decrypt", "--range", &text, "msg"]).unwrap();
        let Command::Decrypt { range, .. } = args.command else { unreachable!() };
        prop_assert_eq!(range, Some(Range { offset, length }));
    }

    #[test]
    fn recipient_pins(
        id in any::<[u8; 64]>(),
        names in prop::collection::vec("[a-zA-Z0-9]{1,16}", 1..6),
    ) {
        let id = Identity::from_bytes(id);
        let mut args = vec!["actual-trash".to_owned(), "encrypt".into(), "--from".into(), id.to_string()];
        for name in &names {
            args.extend(["--to".into(), name.clone()]);
        }
        let Command::Encrypt { from, to, .. } = Cli::try_parse_from(args).unwrap().command else {
            unreachable!()
        };
        prop_assert_eq!(from, id);
        prop_assert_eq!(to, names);
    }

    #[test]
    fn profile_boundaries(bytes in prop::collection::vec(any::<u8>(), 0..=512)) {
        scenarios::config(&bytes);
    }

    #[test]
    fn profile_values(seconds in 0..=i64::MAX, budget in 0..=i64::MAX, port in 1..=u16::MAX) {
        let profile = format!("store='client.store'\nca='ca'\nstale_after_seconds={seconds}\n\
            budget_bytes={budget}\nthreshold=0\n[log]\nurl='https://localhost:{port}'\nkey='key'\n");
        let config = Config::parse(&profile).unwrap();
        prop_assert_eq!(config.budget_bytes, Some(budget as u64));
        prop_assert_eq!(config.stale_after_seconds, seconds as u64);
        let no_ca = profile.replace("ca='ca'\n", "");
        prop_assert!(Config::parse(&no_ca).is_err());
        prop_assert!(Config::parse(&no_ca.replace("https:", "http:")).is_ok());
        prop_assert!(Config::parse(&profile.replace("https:", "ftp:")).is_err());
        let duplicate = format!("threshold=1\n{profile}");
        prop_assert!(Config::parse(&duplicate).is_err());
    }

    #[test]
    fn output_commits_only_on_success(
        bytes in prop::collection::vec(any::<u8>(), 0..1024),
        reject in any::<bool>(),
        race in any::<bool>(),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("output");
        let result = files::output(&path, false, |out| {
            out.write_all(&bytes)?;
            // A competing writer creates the destination after the initial check.
            if race {
                fs::write(&path, b"other")?;
            }
            if reject {
                return Err(Error::reject("rejected"));
            }
            Ok(())
        });
        prop_assert_eq!(result.is_ok(), !reject && !race);
        if race {
            prop_assert_eq!(fs::read(&path).unwrap(), b"other");
        } else if reject {
            prop_assert!(!path.exists());
        } else {
            prop_assert_eq!(fs::read(&path).unwrap(), bytes);
        }
        prop_assert_eq!(fs::read_dir(dir.path()).unwrap().count(), usize::from(path.exists()));
    }
}
