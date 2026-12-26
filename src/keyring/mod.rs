//! Local encrypted keyring (`Keyring` locked → `UnlockedKeyring` unlocked),
//! plus identity reference and nickname helpers (`KEYS.md §6`).
//!
//! A keyring is a single encrypted file holding your secret identity keys,
//! imported peer public keys, unique raw UTF-8 nicknames, and default secret
//! identity, protected at rest under Argon2id, HKDF-SHA-512, a 64-byte key
//! commitment, and AES-256-GCM.
//!
//! # Example
//!
//! ```
//! use actual_trash::keyring::{Argon2Params, IdentityRef, Keyring, Nickname, Passphrase};
//!
//! let tmp = tempfile::tempdir().unwrap();
//! let path = tmp.path().join("keyring");
//! let now = 1_750_000_000;
//! let pw = Passphrase::new("example only")?;
//! let params = Argon2Params::new(32_768, 2, 1)?;
//!
//! let keyring = Keyring::open(&path)?;
//! let (mut unlocked, created) = keyring.unlock_or_create(pw, Some(params))?;
//! assert!(created);
//! let sk = unlocked.generate_identity(now, now + 86_400, true, &[Nickname::new("alice")?])?;
//!
//! let locked = unlocked.lock();
//! assert_eq!(locked.encrypted_params()?, params);
//!
//! let unlocked = locked.unlock_read_only(Passphrase::new("example only")?)?;
//! let alice = IdentityRef::parse("alice")?;
//! assert_eq!(unlocked.resolve_identity_ref(&alice)?, sk.identity());
//! assert!(unlocked.contains_identity(sk.identity()));
//! # Ok::<(), actual_trash::keyring::Error>(())
//! ```
mod codec;
mod envelope;
mod error;
mod store;

use std::{borrow::Borrow, collections::HashSet, fmt, str::FromStr};

use crate::Identity;

pub use envelope::{Argon2Params, Passphrase};
pub use error::{Error, Result};
pub use store::{Keyring, UnlockedKeyring};

/// Maximum passphrase length in UTF-8 bytes (4 KiB).
pub const MAX_PASSPHRASE_LEN: usize = 4096;

/// Maximum UTF-8 byte length of a nickname (`128`).
pub const MAX_NICKNAME_LEN: usize = 128;

/// Summary of importing a signed [`crate::PublicKeySet`] into an
/// [`UnlockedKeyring`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportStats {
    /// The imported participant's 64-byte identity.
    pub identity: Identity,
    /// `true` if the identity was newly added to the keyring.
    pub is_new_identity: bool,
    /// Number of newly inserted `ML-KEM-1024` encapsulation keys.
    pub kem_keys_added: usize,
    /// Number of existing encapsulation keys whose validity window changed.
    pub kem_keys_updated: usize,
    /// Total number of stored encapsulation keys for this identity after import.
    pub total_kem_keys: usize,
}

/// Return `true` if `s` is a valid 128-character ASCII hex identity string.
pub fn is_hex_identity(s: &str) -> bool {
    s.len() == Identity::SIZE * 2 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A validated raw UTF-8 nickname stored in an [`UnlockedKeyring`].
///
/// Nicknames are matched as raw UTF-8 bytes without case folding or Unicode
/// normalization. They are guaranteed to be `1..=128` bytes, have no leading
/// UTF-8 BOM, no leading/trailing whitespace, no control characters, and not
/// be a 128-character ASCII hex string (reserved for raw identity keys).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Nickname(String);

impl Nickname {
    /// Validate and construct a [`Nickname`].
    ///
    /// # Errors
    /// Returns [`Error::InvalidNickname`] if `text` violates any nickname rule.
    pub fn new(text: impl Into<String>) -> Result<Self> {
        let s = text.into();
        validate_nickname_str(&s)?;
        Ok(Self(s))
    }

    /// Validate a batch of raw nickname strings and reject duplicates.
    ///
    /// # Errors
    /// Returns [`Error::InvalidNickname`] if any entry is invalid or
    /// [`Error::DuplicateNickname`] if the same nickname appears more than once.
    pub fn parse_unique<S: AsRef<str>>(raw: &[S]) -> Result<Vec<Self>> {
        let mut out = Vec::with_capacity(raw.len());
        let mut seen = HashSet::with_capacity(raw.len());
        for item in raw {
            let s = item.as_ref();
            validate_nickname_str(s)?;
            if !seen.insert(s) {
                return Err(Error::DuplicateNickname(s.to_owned()));
            }
            out.push(Self(s.to_owned()));
        }
        Ok(out)
    }

    /// Return the raw UTF-8 string slice of this nickname.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume this [`Nickname`] and return its inner `String`.
    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for Nickname {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for Nickname {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Nickname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Nickname {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

impl TryFrom<String> for Nickname {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl TryFrom<&str> for Nickname {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

fn validate_nickname_str(s: &str) -> Result<()> {
    if s.is_empty() {
        return Err(Error::InvalidNickname("nickname must not be empty"));
    }
    if s.len() > MAX_NICKNAME_LEN {
        return Err(Error::InvalidNickname("nickname exceeds 128 bytes"));
    }
    if s.starts_with('\u{feff}') {
        return Err(Error::InvalidNickname(
            "nickname must not begin with a UTF-8 BOM",
        ));
    }
    if s.trim() != s {
        return Err(Error::InvalidNickname(
            "nickname must not have leading or trailing whitespace",
        ));
    }
    if s.chars().any(char::is_control) {
        return Err(Error::InvalidNickname(
            "nickname must not contain control characters",
        ));
    }
    if is_hex_identity(s) {
        return Err(Error::InvalidNickname(
            "nickname must not be a 128-character hex string (reserved for identity keys)",
        ));
    }
    Ok(())
}

/// A parsed identity reference: either a 128-character hex `vk` or a validated
/// [`Nickname`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IdentityRef {
    /// A literal 64-byte identity parsed from 128 ASCII hex characters.
    Hex(Identity),
    /// A validated raw UTF-8 nickname to resolve via [`UnlockedKeyring`].
    Nickname(Nickname),
}

impl IdentityRef {
    /// Parse a string as either a 128-character hex [`Identity`] or a valid
    /// [`Nickname`].
    ///
    /// # Errors
    /// Returns [`Error::InvalidNickname`] if `s` is neither a valid 128-char
    /// hex identity nor a valid nickname.
    pub fn parse(s: &str) -> Result<Self> {
        if let Ok(id) = Identity::from_hex(s) {
            return Ok(Self::Hex(id));
        }
        Ok(Self::Nickname(Nickname::new(s)?))
    }
}

impl FromStr for IdentityRef {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip_and_case_insensitivity() {
        let mut raw = [0u8; Identity::SIZE];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = i as u8;
        }
        let id = Identity::from_bytes(raw);
        let hex = id.to_hex();
        assert_eq!(hex.len(), 128);
        assert_eq!(Identity::from_hex(&hex).unwrap(), id);
        assert_eq!(Identity::from_hex(&hex.to_ascii_uppercase()).unwrap(), id);
        assert!(Identity::from_hex(&hex[..126]).is_err());
        assert!(Identity::from_hex(&format!("{hex}00")).is_err());
        assert!(Identity::from_hex(&"g".repeat(128)).is_err());
    }

    #[test]
    fn nickname_validation_and_batch_rules() {
        for ok in [
            "alice",
            "Alice",
            "café",
            "alice work",
            &"a".repeat(127),
            // 128 bytes of non-hex is valid.
            &"z".repeat(128),
        ] {
            let nick = Nickname::new(ok).unwrap();
            assert_eq!(nick.as_str(), ok);
            assert_eq!(ok.parse::<Nickname>().unwrap(), nick);
        }

        for bad in [
            "",
            " alice",
            "alice ",
            "\talice",
            "alice\nbob",
            "alice\0bob",
            "\u{feff}alice",
            &"z".repeat(129),
            &"a".repeat(128),
            &"A0".repeat(64),
        ] {
            assert!(
                matches!(Nickname::new(bad), Err(Error::InvalidNickname(_))),
                "{bad:?}"
            );
        }

        let batch = Nickname::parse_unique(&["alice", "Alice"]).unwrap();
        assert_eq!(batch.len(), 2);
        assert!(matches!(
            Nickname::parse_unique(&["alice", "alice"]),
            Err(Error::DuplicateNickname(_))
        ));
    }
}
