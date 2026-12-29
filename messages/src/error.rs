//! Error types for signature and message operations.
use crate::SignError;
use std::{fmt, io};

/// Errors returned by signature and message operations.
///
/// Encrypted message operations ([`crate::decrypt`], [`crate::authenticate`],
/// and [`crate::decrypt_reader`]) report all protocol and authentication
/// rejections as the single opaque [`Self::InvalidMessage`] variant. Detached
/// signature operations report invalid signatures or indexes as
/// [`Self::InvalidSignature`] and out-of-bounds ranges as
/// [`Self::InvalidLength`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The encrypted message failed verification, the supplied keys didn't match,
    /// or a receiver or sender list was empty.
    InvalidMessage,
    /// The recipient list is empty, exceeds [`crate::MAX_RECIPIENTS`], or
    /// contains duplicate recipient targets `(id_R, ek_R)`.
    InvalidRecipients,
    /// The file size, encrypted message size, or byte range is out of bounds.
    /// Out-of-bounds seeks on [`crate::DecryptReader`] and [`crate::VerifiedReader`]
    /// return [`io::ErrorKind::InvalidInput`].
    InvalidLength,
    /// A detached signature or index is invalid, no acceptable signer identity
    /// matched, or the acceptable signer list was empty.
    InvalidSignature,
    /// The operating system could not supply randomness.
    Randomness,
    /// Local signing failure. The diagnostic must be safe to display.
    Signing(&'static str),
    /// An underlying cryptographic operation failed.
    Cryptography,
    /// A read, seek, write, or flush failed.
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMessage => f.write_str("message rejected"),
            Self::InvalidRecipients => write!(
                f,
                "recipient count must be between 1 and {max} with unique recipient targets",
                max = crate::MAX_RECIPIENTS
            ),
            Self::InvalidLength => {
                f.write_str("file size, encrypted message size or byte range out of bounds")
            }
            Self::InvalidSignature => f.write_str("signature verification failed"),
            Self::Randomness => f.write_str("operating system randomness unavailable"),
            Self::Signing(reason) => f.write_str(reason),
            Self::Cryptography => f.write_str("cryptographic operation failed"),
            Self::Io(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<SignError> for Error {
    fn from(e: SignError) -> Self {
        match e {
            SignError::Signing(reason) => Self::Signing(reason),
            SignError::Randomness => Self::Randomness,
            SignError::Cryptography => Self::Cryptography,
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
