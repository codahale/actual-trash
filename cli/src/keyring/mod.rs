//! Local SQLite-backed public (`public.db`) and encrypted secret
//! (`secret.db.enc`) keyrings, plus identity hex and nickname resolution.
pub(crate) mod public;
pub(crate) mod secret;

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use actual_trash::Identity;

use crate::Result;

pub(crate) use public::PublicKeyring;
pub(crate) use secret::SecretKeyring;

const APP_DIR_NAME: &str = "actual-trash";
const PUBLIC_DB_NAME: &str = "public.db";
const SECRET_DB_NAME: &str = "secret.db.enc";
const SECRET_LOCK_NAME: &str = "secret.db.lock";

/// Maximum UTF-8 byte length of a nickname.
pub(crate) const MAX_NICKNAME_LEN: usize = 128;

/// Resolved data directory holding `public.db`, `secret.db.enc`, and
/// `secret.db.lock`.
#[derive(Clone, Debug)]
pub(crate) struct DataDir(PathBuf);

impl DataDir {
    /// Resolve the keyring directory from `--data-dir`, `ACTUAL_TRASH_DATA_DIR`,
    /// or the platform default data directory.
    pub(crate) fn resolve(override_dir: Option<PathBuf>) -> Result<Self> {
        if let Some(dir) = override_dir {
            if dir.as_os_str().is_empty() {
                return Err("data directory path must not be empty".into());
            }
            return Ok(Self(dir));
        }
        if let Some(env_dir) = env::var_os("ACTUAL_TRASH_DATA_DIR").filter(|v| !v.is_empty()) {
            return Ok(Self(PathBuf::from(env_dir)));
        }
        Ok(Self(default_data_dir()?))
    }

    #[cfg(test)]
    pub(crate) fn from_path(path: PathBuf) -> Self {
        Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    pub(crate) fn public_db_path(&self) -> PathBuf {
        self.0.join(PUBLIC_DB_NAME)
    }

    pub(crate) fn secret_db_path(&self) -> PathBuf {
        self.0.join(SECRET_DB_NAME)
    }

    pub(crate) fn secret_lock_path(&self) -> PathBuf {
        self.0.join(SECRET_LOCK_NAME)
    }

    /// Ensure the data directory exists, creating it with owner-only (`0700`)
    /// permissions on Unix.
    pub(crate) fn ensure_exists(&self) -> Result<()> {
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

fn default_data_dir() -> Result<PathBuf> {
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
            .ok_or("could not determine data directory: HOME is not set (use --data-dir)")?;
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
            .ok_or(
                "could not determine data directory: LOCALAPPDATA is not set (use --data-dir)",
            )?;
        Ok(PathBuf::from(base).join(APP_DIR_NAME))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err("could not determine default data directory on this platform (use --data-dir)".into())
    }
}

/// Encode a 64-byte `SLH-DSA-SHAKE-256s` identity as 128 lowercase hex chars.
pub(crate) fn encode_identity_hex(id: &Identity) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(Identity::SIZE * 2);
    for &byte in id.as_bytes() {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Parse a 128-character ASCII hex string (case-insensitive) into an `Identity`.
pub(crate) fn parse_identity_hex(s: &str) -> Option<Identity> {
    if s.len() != Identity::SIZE * 2 || !s.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; Identity::SIZE];
    for (dst, &[hi_b, lo_b]) in bytes.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        *dst = (hi << 4) | lo;
    }
    Some(Identity::from_bytes(bytes))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Return `true` if `s` is a valid 128-character ASCII hex identity string.
pub(crate) fn is_hex_identity(s: &str) -> bool {
    s.len() == Identity::SIZE * 2 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validate a raw UTF-8 nickname.
///
/// Nicknames are matched as raw UTF-8 bytes without case folding or Unicode
/// normalization. They must be 1..=128 bytes, have no leading UTF-8 BOM, no
/// leading/trailing whitespace, no control characters, and must not be a
/// 128-character ASCII hex string (which is reserved for raw identity keys).
pub(crate) fn validate_nickname(s: &str) -> Result<()> {
    if s.is_empty() {
        return Err("nickname must not be empty".into());
    }
    if s.len() > MAX_NICKNAME_LEN {
        return Err(format!("nickname exceeds {MAX_NICKNAME_LEN} bytes").into());
    }
    if s.starts_with('\u{feff}') {
        return Err("nickname must not begin with a UTF-8 BOM".into());
    }
    if s.trim() != s {
        return Err("nickname must not have leading or trailing whitespace".into());
    }
    if s.chars().any(char::is_control) {
        return Err("nickname must not contain control characters".into());
    }
    if is_hex_identity(s) {
        return Err(
            "nickname must not be a 128-character hex string (reserved for identity keys)".into(),
        );
    }
    Ok(())
}

/// A parsed CLI identity reference: either a 128-character hex `vk` or a raw
/// UTF-8 nickname.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdentityRef<'a> {
    Hex(Identity),
    Nickname(&'a str),
}

impl<'a> IdentityRef<'a> {
    pub(crate) fn parse(s: &'a str) -> Result<Self> {
        if let Some(id) = parse_identity_hex(s) {
            return Ok(Self::Hex(id));
        }
        validate_nickname(s)?;
        Ok(Self::Nickname(s))
    }
}

/// Format an identity for human-readable CLI output using its nicknames (if
/// available) or its lowercase 128-character hex public key.
pub(crate) fn format_identity(id: Identity, nicknames: &[String]) -> String {
    if nicknames.is_empty() {
        encode_identity_hex(&id)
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
        let hex = encode_identity_hex(&id);
        assert_eq!(hex.len(), 128);
        assert_eq!(parse_identity_hex(&hex), Some(id));
        assert_eq!(parse_identity_hex(&hex.to_ascii_uppercase()), Some(id));
        assert_eq!(parse_identity_hex(&hex[..126]), None);
        assert_eq!(parse_identity_hex(&format!("{hex}00")), None);
        assert_eq!(parse_identity_hex(&"g".repeat(128)), None);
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
            assert!(validate_nickname(bad).is_err(), "{bad:?}");
        }
    }
}
