//! Local display text only. Never feed these strings into the signature transcript.
use crate::files::pipe;
use actual_trash_client::store::Publication;
use actual_trash_keys::{Identity, State};
use std::{collections::BTreeSet, path::Path};

// Quote user-controlled names and escape controls, including bidi overrides.
// Bound the rendered length and keep the closing quote outside the limit.
fn label(name: &str) -> String {
    let mut text = String::from("\"");
    let mut length = 0;
    for c in name.chars() {
        let escaped = c.escape_debug();
        length += escaped.clone().count();
        if length > 24 {
            text.push('…');
            break;
        }
        text.extend(escaped);
    }
    text.push('"');
    text
}

pub(crate) fn signature(path: &Path, indexed: bool) -> String {
    let input = if pipe(path) {
        "standard input".to_owned()
    } else if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        label(name)
    } else {
        "the input file".to_owned()
    };
    if indexed {
        format!("create an indexed signature for {input}")
    } else {
        format!("sign {input}")
    }
}

pub(crate) fn encryption(from: Identity, ids: &[Identity], names: &[String]) -> String {
    // The client deduplicates targets by ID. --self appends one ID without a name.
    let mut distinct: BTreeSet<_> = ids.iter().copied().collect();
    let count = distinct.len();
    let own = distinct.remove(&from);
    let recipients = if count > 2 {
        let suffix = if own { " including yourself" } else { "" };
        format!("{count} recipients{suffix}")
    } else {
        let mut labels = Vec::new();
        for (id, name) in ids.iter().zip(names) {
            if distinct.remove(id) {
                labels.push(label(name));
            }
        }
        if own {
            labels.push("yourself".into());
        }
        labels.join(" and ")
    };
    format!("sign an encrypted message for {recipients}")
}

pub(crate) fn publication(previous: Option<&State>, choice: Publication, pending: bool) -> String {
    let action = match (previous, choice) {
        (None, Publication::Rotate) => "publish this identity and its encryption key",
        (None, Publication::SigningOnly) => "publish this identity for signing only",
        (Some(State::Active { ek: None, .. }), Publication::Rotate) => {
            "enable encryption for this identity"
        }
        (Some(_), Publication::Rotate) => "rotate this identity's encryption key",
        (Some(_), Publication::SigningOnly) => {
            "retire the encryption key and switch to signing only"
        }
    };
    if pending {
        format!("replace the pending publication and {action}")
    } else {
        action.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actual_trash::DecapsulationKey1024;

    const ALICE: Identity = Identity::from_bytes([1; 64]);
    const BOB: Identity = Identity::from_bytes([2; 64]);
    const CAROL: Identity = Identity::from_bytes([3; 64]);

    #[test]
    fn describe_only_the_basename_or_stdin() {
        assert_eq!(
            signature(Path::new("private/report.pdf"), false),
            r#"sign "report.pdf""#
        );
        assert_eq!(
            signature(Path::new("-"), true),
            "create an indexed signature for standard input"
        );
        assert_eq!(signature(Path::new("-"), false), "sign standard input");
        assert_eq!(signature(Path::new(""), false), "sign the input file");
        assert_eq!(label(""), "\"\"");
        assert_eq!(label("A\n\x1b\u{202e}\""), r#""A\n\u{1b}\u{202e}\"""#);
        assert_eq!(label(&"a".repeat(4096)), format!("\"{}…\"", "a".repeat(24)));
        #[cfg(unix)]
        {
            use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
            assert_eq!(
                signature(Path::new(OsStr::from_bytes(b"\xff")), false),
                "sign the input file"
            );
        }
    }

    #[test]
    fn recipients_follow_resolved_ids() {
        let describe = |ids: &[Identity], names: &[&str]| {
            let names: Vec<_> = names.iter().map(|s| s.to_string()).collect();
            encryption(ALICE, ids, &names)
        };
        assert_eq!(
            describe(&[BOB, BOB, ALICE], &["Bob", "Bobby"]),
            r#"sign an encrypted message for "Bob" and yourself"#
        );
        assert_eq!(
            describe(&[ALICE, ALICE], &["Myself"]),
            "sign an encrypted message for yourself"
        );
        assert_eq!(
            describe(&[BOB, CAROL], &["yourself", "Carol"]),
            r#"sign an encrypted message for "yourself" and "Carol""#
        );
        assert_eq!(
            describe(&[BOB, CAROL, BOB, ALICE], &["Bob", "Carol", "Bob"]),
            "sign an encrypted message for 3 recipients including yourself"
        );
        assert_eq!(
            describe(
                &[BOB, CAROL, Identity::from_bytes([4; 64])],
                &["Bob", "Carol", "Dave"]
            ),
            "sign an encrypted message for 3 recipients"
        );
    }

    #[test]
    fn distinguish_initial_publication_and_changes() {
        use Publication::{Rotate, SigningOnly};
        let receiver = DecapsulationKey1024::from_seed(&[3; 64]).unwrap();
        let active = State::Active {
            seq: 0,
            ek: Some(Box::new(receiver.encapsulation_key().clone())),
            leaf_hash: [0; 64],
        };
        let signing = State::Active {
            seq: 1,
            ek: None,
            leaf_hash: [1; 64],
        };
        for (previous, choice, description) in [
            (None, Rotate, "publish this identity and its encryption key"),
            (None, SigningOnly, "publish this identity for signing only"),
            (
                Some(&active),
                Rotate,
                "rotate this identity's encryption key",
            ),
            (
                Some(&active),
                SigningOnly,
                "retire the encryption key and switch to signing only",
            ),
            (
                Some(&signing),
                Rotate,
                "enable encryption for this identity",
            ),
        ] {
            assert_eq!(publication(previous, choice, false), description);
            assert_eq!(
                publication(previous, choice, true),
                format!("replace the pending publication and {description}")
            );
        }
    }
}
