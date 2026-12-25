//! Passphrase reading and public key set file decoding.
use std::{error::Error, io, path::Path};

use actual_trash::{
    PublicKeySet,
    keyring::{Error as KeyringError, Passphrase},
};
use zeroize::Zeroizing;

use crate::{
    Result,
    args::Password,
    io::{open_input, read_bytes},
};

fn passphrase_matches(expected: &Passphrase, confirm: &str) -> bool {
    Passphrase::new(confirm).is_ok_and(|pw| pw == *expected)
}

fn prompt_error(err: io::Error) -> Box<dyn Error> {
    format!(
        "could not read passphrase from terminal: {err} (use --passphrase-file when no terminal is attached)"
    )
    .into()
}

fn annotate_passphrase_error(path: &Path, err: KeyringError) -> Box<dyn Error> {
    match err {
        KeyringError::Io(io_err) => io_err.into(),
        other => format!("{path:?}: {other}").into(),
    }
}

impl Password {
    pub(crate) fn read_file(&self) -> Result<Option<Passphrase>> {
        let Some(path) = &self.passphrase_file else {
            return Ok(None);
        };
        let input = open_input(path)?;
        let pw = Passphrase::from_reader(input).map_err(|e| annotate_passphrase_error(path, e))?;
        Ok(Some(pw))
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
    use actual_trash::keyring::MAX_PASSPHRASE_LEN;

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
    fn passphrase_file_errors_include_path_prefix() {
        let err = annotate_passphrase_error(Path::new("pw"), KeyringError::InvalidPassphrase);
        let msg = err.to_string();
        assert!(msg.starts_with("\"pw\": "), "missing path prefix: {msg}");
    }

    #[test]
    fn prompt_error_mentions_passphrase_file() {
        let err = prompt_error(io::Error::from_raw_os_error(6));
        let message = err.to_string();
        assert!(message.contains("--passphrase-file"), "{message}");
        assert!(message.contains("terminal"), "{message}");
    }
}
