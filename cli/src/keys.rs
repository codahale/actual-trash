//! Passphrase reading, key loading, and identity path lookup.
use std::{
    collections::{HashMap, HashSet},
    error::Error,
    io::{self, Read},
    path::{Path, PathBuf},
};

use actual_trash::{Identity, MAX_PASSPHRASE_LEN, Passphrase, PublicKeySet, Recipient, SecretKey};
use zeroize::Zeroizing;

use crate::{
    Result,
    args::{Password, Signer},
    io::{open_input, read_bytes},
};

pub(crate) type RecipientMap<'a> = HashMap<[u8; 64], &'a Path>;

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

impl Signer {
    pub(crate) fn inputs(&self) -> impl Iterator<Item = &PathBuf> {
        [&self.identity]
            .into_iter()
            .chain(&self.password.passphrase_file)
    }

    pub(crate) fn unlock(&self) -> Result<SecretKey> {
        let encoded = read_encrypted_key(&self.identity)?;
        let pw = self.password.read()?;
        unlock_key(&self.identity, &encoded, &pw)
    }
}

pub(crate) fn read_public_key_sets(paths: &[PathBuf]) -> Result<Vec<PublicKeySet>> {
    paths
        .iter()
        .map(|path| {
            let encoded = read_bytes(path, PublicKeySet::MAX_ENCODED_LEN + 1)?;
            PublicKeySet::decode(&encoded)
                .map_err(|_| format!("{path:?}: invalid public key").into())
        })
        .collect()
}

pub(crate) fn read_recipients(
    paths: &[PathBuf],
    now: u64,
) -> Result<(Vec<Recipient>, RecipientMap<'_>)> {
    let key_sets = read_public_key_sets(paths)?;
    let mut recipients = Vec::with_capacity(key_sets.len());
    let mut seen: RecipientMap<'_> = HashMap::new();
    for (set, path) in key_sets.iter().zip(paths) {
        let active = set.active_recipients(now);
        if active.is_empty() {
            return Err(format!("{path:?}: public key set has no active encryption keys").into());
        }
        for target in active {
            if let Some(first) = seen.insert(*target.kem_key_hash(), path.as_path()) {
                return Err(
                    format!("{path:?} and {first:?} contain the same recipient key").into(),
                );
            }
            recipients.push(target);
        }
    }
    Ok((recipients, seen))
}

fn read_encrypted_key(path: &Path) -> Result<Vec<u8>> {
    let mut encoded = read_bytes(path, SecretKey::MAX_ENCRYPTED_LEN + 1)?;
    SecretKey::encrypted_params(&encoded).map_err(|_| {
        format!("{path:?}: could not unlock secret key. Check the key file and passphrase")
    })?;
    if encoded.ends_with(b"\n") {
        encoded.pop();
    }
    Ok(encoded)
}

fn unlock_key(path: &Path, encoded: &[u8], passphrase: &Passphrase) -> Result<SecretKey> {
    SecretKey::decrypt(encoded, passphrase).map_err(|err| match err {
        actual_trash::Error::InvalidKey => {
            format!("{path:?}: could not unlock secret key. Check the key file and passphrase")
                .into()
        }
        _ => format!("{path:?}: {err}").into(),
    })
}

pub(crate) fn unlock_identities<'a>(
    paths: &'a [PathBuf],
    password: &Password,
) -> Result<(Vec<&'a Path>, Vec<SecretKey>)> {
    let mut unique_encoded = Vec::with_capacity(paths.len());
    let mut seen_encoded = HashSet::with_capacity(paths.len());
    for path in paths {
        let key = read_encrypted_key(path)?;
        if seen_encoded.insert(key.clone()) {
            unique_encoded.push((path.as_path(), key));
        }
    }
    let shared = password.read_file()?;
    let mut kept_paths = Vec::with_capacity(unique_encoded.len());
    let mut keys = Vec::with_capacity(unique_encoded.len());
    for (path, key) in unique_encoded {
        let pw = match &shared {
            Some(pw) => pw,
            None => &Password::prompt(&format!("Passphrase for {path:?}: "))?,
        };
        let unlocked = unlock_key(path, &key, pw)?;
        kept_paths.push(path);
        keys.push(unlocked);
    }
    Ok((kept_paths, keys))
}

pub(crate) fn identity_path<'a, K: AsRef<Identity> + 'a>(
    paths: impl IntoIterator<Item = &'a Path>,
    keys: impl IntoIterator<Item = &'a K>,
    matched: Identity,
) -> &'a Path {
    paths
        .into_iter()
        .zip(keys)
        .find_map(|(path, key)| (*key.as_ref() == matched).then_some(path))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use actual_trash::Argon2Params;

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

    #[test]
    fn unlock_identities_deduplicates_duplicate_encoded_keys() {
        let dir = tempfile::tempdir().unwrap();
        let pw_path = dir.path().join("pw");
        std::fs::write(&pw_path, "secret\n").unwrap();
        let pw = Passphrase::new("secret").unwrap();
        let params = Argon2Params::new(32768, 2, 1).unwrap();

        let key_a = SecretKey::from_slh_seed(&[1; 96]);
        let key_b = SecretKey::from_slh_seed(&[2; 96]);
        let stored_a1 = key_a.encrypt_with_params(&pw, params).unwrap();
        let stored_b = key_b.encrypt_with_params(&pw, params).unwrap();

        let path_a1 = dir.path().join("a1.key");
        let path_a1_nl = dir.path().join("a1_nl.key");
        let path_b = dir.path().join("b.key");
        std::fs::write(&path_a1, &stored_a1).unwrap();
        std::fs::write(&path_a1_nl, format!("{stored_a1}\n")).unwrap();
        std::fs::write(&path_b, &stored_b).unwrap();

        let password = Password {
            passphrase_file: Some(pw_path),
        };
        let paths = [path_a1.clone(), path_a1_nl, path_b.clone()];
        let (kept_paths, keys) = unlock_identities(&paths, &password).unwrap();
        assert_eq!(kept_paths, vec![path_a1.as_path(), path_b.as_path()]);
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].identity(), key_a.identity());
        assert_eq!(keys[1].identity(), key_b.identity());
    }
}
