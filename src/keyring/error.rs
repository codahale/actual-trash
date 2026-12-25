//! Error types for local public and secret keyring operations.
use std::{
    fmt, io,
    path::{Path, PathBuf},
};

use crate::Identity;

/// Result type returned by [`crate::keyring`] operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by [`crate::keyring`] operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The secret keyring file (`secret.db.enc`) does not exist yet.
    NotFound,
    /// A secret keyring already exists and custom Argon2id parameters cannot
    /// be applied to an existing keyring.
    AlreadyExists,
    /// The keyring directory path is empty or could not be resolved on this platform.
    InvalidDirectory(&'static str),
    /// The passphrase starts with a byte-order mark, is empty, or exceeds
    /// [`super::MAX_PASSPHRASE_LEN`] bytes.
    InvalidPassphrase,
    /// A setting is outside the range accepted by [`super::Argon2Params::new`].
    InvalidArgon2Params,
    /// The encrypted secret keyring header, key commitment, or GCM tag failed
    /// validation (including an incorrect passphrase).
    UnlockFailed,
    /// The encrypted secret keyring exceeds [`super::SecretKeyring::MAX_FILE_SIZE`].
    TooLarge,
    /// Attempted to save a read-only [`super::SecretKeyring`].
    ReadOnly,
    /// The SQLite keyring database contains malformed or inconsistent rows.
    Corrupt(&'static str),
    /// The requested identity is not present in the public keyring.
    UnknownIdentity(Identity),
    /// The requested identity does not have a secret key in the secret keyring.
    MissingSecretKey(Identity),
    /// A nickname failed validation rules.
    InvalidNickname(&'static str),
    /// A nickname appeared more than once in the same batch.
    DuplicateNickname(String),
    /// A nickname is already bound to an identity in the secret keyring.
    NicknameInUse(String),
    /// The requested nickname does not exist in the secret keyring.
    UnknownNickname(String),
    /// A Unix timestamp exceeds SQLite's signed 64-bit integer range (`i64::MAX`).
    TimestampOutOfRange,
    /// An underlying cryptographic or key-validation error from [`crate::Error`].
    Protocol(crate::Error),
    /// An underlying SQLite database error.
    Database(rusqlite::Error),
    /// A filesystem or locking I/O error.
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("secret keyring does not exist"),
            Self::AlreadyExists => f.write_str(
                "secret keyring already exists; Argon2id parameters can only be set when creating a new keyring",
            ),
            Self::InvalidDirectory(msg) => f.write_str(msg),
            Self::InvalidPassphrase => write!(
                f,
                "passphrase is empty, exceeds {} bytes, or starts with a byte-order mark",
                super::MAX_PASSPHRASE_LEN
            ),
            Self::InvalidArgon2Params => write!(
                f,
                "Argon2id requires {} to {} KiB, {} to {} iterations, and {} to {} lanes",
                super::Argon2Params::MEMORY_KIB.start(),
                super::Argon2Params::MEMORY_KIB.end(),
                super::Argon2Params::ITERATIONS.start(),
                super::Argon2Params::ITERATIONS.end(),
                super::Argon2Params::LANES.start(),
                super::Argon2Params::LANES.end(),
            ),
            Self::UnlockFailed => f.write_str("could not unlock secret keyring"),
            Self::TooLarge => f.write_str("secret keyring exceeds size limit"),
            Self::ReadOnly => f.write_str("cannot save a read-only secret keyring"),
            Self::Corrupt(msg) => write!(f, "corrupt keyring: {msg}"),
            Self::UnknownIdentity(id) => {
                write!(f, "identity {id} is not in the public keyring")
            }
            Self::MissingSecretKey(id) => {
                write!(f, "identity {id} does not have a secret key")
            }
            Self::InvalidNickname(msg) => f.write_str(msg),
            Self::DuplicateNickname(nick) => write!(f, "duplicate nickname {nick:?}"),
            Self::NicknameInUse(nick) => write!(f, "nickname {nick:?} is already in use"),
            Self::UnknownNickname(nick) => write!(f, "unknown nickname {nick:?}"),
            Self::TimestampOutOfRange => {
                f.write_str("timestamp exceeds SQLite signed 64-bit integer range")
            }
            Self::Protocol(err) => err.fmt(f),
            Self::Database(err) => err.fmt(f),
            Self::Io(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(err) => Some(err),
            Self::Database(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<crate::Error> for Error {
    fn from(err: crate::Error) -> Self {
        Self::Protocol(err)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(err: rusqlite::Error) -> Self {
        Self::Database(err)
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

#[derive(Debug)]
struct PathIoError {
    path: PathBuf,
    source: io::Error,
}

impl fmt::Display for PathIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.path, self.source)
    }
}

impl std::error::Error for PathIoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

pub(super) fn path_io_error(path: &Path, source: io::Error) -> Error {
    Error::Io(io::Error::new(
        source.kind(),
        PathIoError {
            path: path.to_owned(),
            source,
        },
    ))
}
