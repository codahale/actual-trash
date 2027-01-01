#![forbid(unsafe_code)]

#[path = "../../test-support/proptest.rs"]
mod proptest_config;

use actual_trash_identity::Identity;
use proptest::prelude::*;
use proptest_config::proptest_config;

proptest! {
    #![proptest_config(proptest_config(64, file!()))]

    #[test]
    fn identity_text_is_canonical(bytes in any::<[u8; 64]>(), pos in 0..128usize, bad in any::<u8>()) {
        let id = Identity::from_bytes(bytes);
        let mut text = id.to_string();
        prop_assert_eq!(text.len(), 128);
        prop_assert_eq!(text.parse::<Identity>(), Ok(id));
        text.replace_range(pos..pos + 1, &char::from(bad).to_string());
        let parsed = text.parse::<Identity>();
        prop_assert_eq!(parsed.is_ok(), matches!(bad, b'0'..=b'9' | b'a'..=b'f'));
        if let Ok(value) = parsed {
            prop_assert_eq!(value.to_string(), text);
        }
    }
}

#[test]
fn strict_text_encodings() {
    let id = Identity::from_bytes([0xab; 64]).to_string();
    for bad in [
        id[..127].to_owned(),
        id.to_uppercase(),
        format!(" {id}"),
        format!("+{}", &id[1..]),
        format!("{}\n", &id[1..]),
        format!("é{}", &id[2..]),
    ] {
        assert!(bad.parse::<Identity>().is_err());
    }
}
