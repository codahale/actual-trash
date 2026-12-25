//! Passphrase reading and public key set file decoding.
use std::{
    error::Error,
    io::{self, Read},
    path::Path,
};

use actual_trash::{
    PublicKeySet,
    keyring::{MAX_PASSPHRASE_LEN, Passphrase},
};
use zeroize::Zeroizing;

use crate::{
    Result,
    args::Password,
    io::{open_input, read_bytes},
};

pub(crate) fn parse_passphrase_bytes(
    path: &Path,
    bytes: &mut Zeroizing<Vec<u8>>,
) -> Result<Passphrase> {
    if bytes.len() > MAX_PASSPHRASE_LEN + 2 {
        return Err(format!("{path:?}: passphrase exceeds 4 KiB").into());
    }
    if bytes.ends_with(b"\r\n") {
        let new_len = bytes.len() - 2;
        bytes.truncate(new_len);
    } else if bytes.ends_with(b"\n") {
        bytes.pop();
    }
    if bytes.len() > MAX_PASSPHRASE_LEN {
        return Err(format!("{path:?}: passphrase exceeds 4 KiB").into());
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| format!("{path:?}: passphrase must be valid UTF-8"))?;
    Passphrase::new(text).map_err(|e| format!("{path:?}: {e}").into())
}

fn passphrase_matches(expected: &Passphrase, confirm: &str) -> bool {
    Passphrase::new(confirm).is_ok_and(|pw| pw == *expected)
}

fn prompt_error(err: io::Error) -> Box<dyn Error> {
    format!(
        "could not read passphrase from terminal: {err} (use --passphrase-file when no terminal is attached)"
    )
    .into()
}

impl Password {
    pub(crate) fn read_file(&self) -> Result<Option<Passphrase>> {
        let Some(path) = &self.passphrase_file else {
            return Ok(None);
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE_LEN + 3));
        open_input(path)?
            .take((MAX_PASSPHRASE_LEN + 3) as u64)
            .read_to_end(&mut bytes)?;
        Ok(Some(parse_passphrase_bytes(path, &mut bytes)?))
    }

    fn prompt_raw(prompt: &str) -> Result<Zeroizing<String>> {
        rpassword::prompt_password(prompt)
            .map(Zeroizing::new)
            .map_err(prompt_error)
    }

    pub(crate) fn prompt(prompt: &str) -> Result<Passphrase> {
        let text = Self::prompt_raw(prompt)?;
        Ok(Passphrase::new(&text)?)
    }

    pub(crate) fn read(&self) -> Result<Passphrase> {
        match self.read_file()? {
            Some(pw) => Ok(pw),
            None => Self::prompt("Passphrase: "),
        }
    }

    pub(crate) fn read_new(&self) -> Result<Passphrase> {
        if let Some(pw) = self.read_file()? {
            return Ok(pw);
        }
        let pw = Self::prompt("New passphrase: ")?;
        let confirm = Self::prompt_raw("Confirm passphrase: ")?;
        if !passphrase_matches(&pw, &confirm) {
            return Err("passphrases do not match".into());
        }
        Ok(pw)
    }
}

pub(crate) fn read_public_key_set(path: &Path) -> Result<PublicKeySet> {
    let encoded = read_bytes(path, PublicKeySet::MAX_ENCODED_LEN + 1)?;
    PublicKeySet::decode(&encoded).map_err(|_| format!("{path:?}: invalid public key").into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_confirmation_treats_invalid_confirm_as_mismatch() {
        let expected = Passphrase::new("correct").unwrap();
        assert!(passphrase_matches(&expected, "correct"));
        assert!(!passphrase_matches(&expected, "wrong"));
        assert!(!passphrase_matches(&expected, ""));
        assert!(!passphrase_matches(&expected, "\u{feff}correct"));
        assert!(!passphrase_matches(
            &expected,
            &"a".repeat(MAX_PASSPHRASE_LEN + 1)
        ));
    }

    #[test]
    fn prompt_error_mentions_passphrase_file() {
        let err = prompt_error(io::Error::from_raw_os_error(6));
        let message = err.to_string();
        assert!(message.contains("--passphrase-file"), "{message}");
        assert!(message.contains("terminal"), "{message}");
    }
}
