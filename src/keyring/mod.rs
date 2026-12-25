//! Local SQLite-backed public (`public.db`) and passphrase-encrypted secret
//! (`secret.db.enc`) keyrings, plus identity reference and nickname helpers
//! (§4.3).
//!
//! Public keys live in plaintext `public.db` so signature verification (by
//! raw hex identity) and importing `.pub` key sets without nicknames work
//! without unlocking the secret keyring. Secret keys, the default secret
//! identity, and unique raw UTF-8 nicknames live inside `secret.db.enc`, an
//! in-memory SQLite database protected at rest under Argon2id, HKDF-SHA-512,
//! a 64-byte key commitment, and AES-256-GCM.
//!
//! # Example
//!
//! ```
//! use actual_trash::{
//!     SecretKey,
//!     keyring::{Argon2Params, KeyringDir, Passphrase, PublicKeyring, SecretKeyring},
//! };
//!
//! let tmp = tempfile::tempdir().unwrap();
//! let dir = KeyringDir::new(tmp.path())?;
//! let now = 1_750_000_000;
//! let sk = SecretKey::generate(now, now + 86_400)?;
//! let pw = Passphrase::new("example only")?;
//! let params = Argon2Params::new(32_768, 2, 1)?;
//!
//! let (mut secret, created) = SecretKeyring::open_or_create(&dir, pw, Some(params))?;
//! assert!(created);
//! secret.insert_secret_key(&sk, now, true, &["alice".to_string()])?;
//! secret.save()?;
//!
//! let mut public = PublicKeyring::open_or_create(&dir)?;
//! public.upsert_local_key(&sk, now)?;
//! assert!(public.contains_identity(sk.identity())?);
//! # Ok::<(), actual_trash::keyring::Error>(())
//! ```
mod envelope;
mod error;
mod public;
mod secret;

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use crate::Identity;

pub use envelope::{Argon2Params, Passphrase};
pub use error::{Error, Result};
pub use public::{ImportStats, PublicKeyring};
pub use secret::SecretKeyring;

const APP_DIR_NAME: &str = "actual-trash";

/// Maximum passphrase length in UTF-8 bytes (4 KiB).
pub const MAX_PASSPHRASE_LEN: usize = 4096;

/// Filename of the plaintext SQLite public keyring inside a [`KeyringDir`].
pub const PUBLIC_DB_NAME: &str = "public.db";
/// Filename of the encrypted SQLite secret keyring inside a [`KeyringDir`].
pub const SECRET_DB_NAME: &str = "secret.db.enc";
/// Filename of the advisory lock file coordinating access to [`SECRET_DB_NAME`].
pub const SECRET_LOCK_NAME: &str = "secret.db.lock";

/// Maximum UTF-8 byte length of a nickname (`128`).
pub const MAX_NICKNAME_LEN: usize = 128;

/// Resolved directory holding `public.db`, `secret.db.enc`, and `secret.db.lock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyringDir(PathBuf);

impl KeyringDir {
    /// Construct a [`KeyringDir`] from an explicit directory path.
    ///
    /// # Errors
    /// Returns [`Error::InvalidDirectory`] if `path` is empty.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(Error::InvalidDirectory(
                "data directory path must not be empty",
            ));
        }
        Ok(Self(path))
    }

    /// Resolve the default keyring directory from `ACTUAL_TRASH_DATA_DIR` or
    /// the platform application-data directory.
    ///
    /// # Errors
    /// Returns [`Error::InvalidDirectory`] if no platform default directory
    /// can be determined.
    pub fn default_dir() -> Result<Self> {
        if let Some(env_dir) = env::var_os("ACTUAL_TRASH_DATA_DIR").filter(|v| !v.is_empty()) {
            return Ok(Self(PathBuf::from(env_dir)));
        }
        Ok(Self(platform_data_dir()?))
    }

    /// Resolve the keyring directory from an optional override path, falling
    /// back to [`Self::default_dir`].
    ///
    /// # Errors
    /// Returns [`Error::InvalidDirectory`] if `override_dir` is empty or the
    /// platform default directory cannot be determined.
    pub fn resolve(override_dir: Option<PathBuf>) -> Result<Self> {
        match override_dir {
            Some(dir) => Self::new(dir),
            None => Self::default_dir(),
        }
    }

    /// Return the underlying directory path.
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Return the path to `public.db` inside this directory.
    pub fn public_db_path(&self) -> PathBuf {
        self.0.join(PUBLIC_DB_NAME)
    }

    /// Return the path to `secret.db.enc` inside this directory.
    pub fn secret_db_path(&self) -> PathBuf {
        self.0.join(SECRET_DB_NAME)
    }

    /// Return the path to `secret.db.lock` inside this directory.
    pub fn secret_lock_path(&self) -> PathBuf {
        self.0.join(SECRET_LOCK_NAME)
    }

    /// Ensure the keyring directory exists, creating it with owner-only
    /// (`0700`) permissions on Unix.
    pub fn ensure_exists(&self) -> Result<()> {
        if self.0.is_dir() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(&self.0)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(&self.0)?;
        }
        Ok(())
    }
}

fn platform_data_dir() -> Result<PathBuf> {
    #[cfg(unix)]
    {
        if let Some(xdg) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            let path = PathBuf::from(xdg);
            if path.is_absolute() {
                return Ok(path.join(APP_DIR_NAME));
            }
        }
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or(Error::InvalidDirectory(
                "could not determine data directory: HOME is not set (use --data-dir)",
            ))?;
        let home = PathBuf::from(home);
        #[cfg(target_os = "macos")]
        {
            Ok(home
                .join("Library")
                .join("Application Support")
                .join(APP_DIR_NAME))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(home.join(".local").join("share").join(APP_DIR_NAME))
        }
    }
    #[cfg(windows)]
    {
        let base = env::var_os("LOCALAPPDATA")
            .or_else(|| env::var_os("APPDATA"))
            .filter(|v| !v.is_empty())
            .ok_or(Error::InvalidDirectory(
                "could not determine data directory: LOCALAPPDATA is not set (use --data-dir)",
            ))?;
        Ok(PathBuf::from(base).join(APP_DIR_NAME))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(Error::InvalidDirectory(
            "could not determine default data directory on this platform (use --data-dir)",
        ))
    }
}

/// Return `true` if `s` is a valid 128-character ASCII hex identity string.
pub fn is_hex_identity(s: &str) -> bool {
    s.len() == Identity::SIZE * 2 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validate a raw UTF-8 nickname.
///
/// Nicknames are matched as raw UTF-8 bytes without case folding or Unicode
/// normalization. They must be `1..=128` bytes, have no leading UTF-8 BOM, no
/// leading/trailing whitespace, no control characters, and must not be a
/// 128-character ASCII hex string (which is reserved for raw identity keys).
///
/// # Errors
/// Returns [`Error::InvalidNickname`] if `s` violates any rule above.
pub fn validate_nickname(s: &str) -> Result<()> {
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

/// A parsed identity reference: either a 128-character hex `vk` or a raw
/// UTF-8 nickname.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityRef<'a> {
    /// A literal 64-byte identity parsed from 128 ASCII hex characters.
    Hex(Identity),
    /// A validated raw UTF-8 nickname to resolve via [`SecretKeyring`].
    Nickname(&'a str),
}

impl<'a> IdentityRef<'a> {
    /// Parse a string as either a 128-character hex [`Identity`] or a valid
    /// raw UTF-8 nickname.
    ///
    /// # Errors
    /// Returns [`Error::InvalidNickname`] if `s` is neither a valid 128-char
    /// hex identity nor a valid nickname.
    pub fn parse(s: &'a str) -> Result<Self> {
        if let Ok(id) = Identity::from_hex(s) {
            return Ok(Self::Hex(id));
        }
        validate_nickname(s)?;
        Ok(Self::Nickname(s))
    }
}

/// Format an identity for human-readable output using its nicknames (if
/// available) or its lowercase 128-character hex public key.
pub fn format_identity(id: Identity, nicknames: &[String]) -> String {
    if nicknames.is_empty() {
        id.to_hex()
    } else {
        nicknames.join(", ")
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
    fn nickname_validation_rules() {
        assert!(validate_nickname("alice").is_ok());
        assert!(validate_nickname("Alice").is_ok());
        assert!(validate_nickname("café").is_ok());
        assert!(validate_nickname("alice work").is_ok());
        assert!(validate_nickname(&"a".repeat(127)).is_ok());
        // 128 bytes of non-hex is valid.
        assert!(validate_nickname(&"z".repeat(128)).is_ok());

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
                matches!(validate_nickname(bad), Err(Error::InvalidNickname(_))),
                "{bad:?}"
            );
        }
    }
}
