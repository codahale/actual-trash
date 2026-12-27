//! Error types for signature and message operations.
use std::{fmt, io};

/// Errors returned by signature and message operations.
///
/// Encrypted message operations ([`crate::decrypt`], [`crate::authenticate`],
/// [`crate::decrypt_reader`], and their `*_with_options` variants) report all
/// protocol and authentication rejections as the single opaque
/// [`Self::InvalidMessage`] variant. Detached signature operations report
/// invalid signatures or indexes as [`Self::InvalidSignature`] and
/// out-of-bounds ranges as [`Self::InvalidLength`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The encrypted message failed verification, the supplied keys didn't match,
    /// or a receiver or sender list was empty.
    InvalidMessage,
    /// The recipient list is empty, exceeds [`crate::MAX_RECIPIENTS`], contains
    /// duplicate recipient targets `(vk_R, ek_R)`, or a recipient limit passed
    /// to [`crate::DecryptOptions::with_max_recipients`] is outside
    /// `8..=[crate::MAX_RECIPIENTS]`.
    InvalidRecipients,
    /// The file size, encrypted message size, or byte range is out of bounds.
    /// (Out-of-bounds seeks on [`crate::DecryptReader`] return
    /// [`io::ErrorKind::InvalidInput`] instead.)
    InvalidLength,
    /// A detached signature or index is invalid, or no acceptable signer
    /// identity matched.
    InvalidSignature,
    /// The operating system could not supply randomness.
    Randomness,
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
                "recipient count must be between 1 and {max} with unique recipient targets, and recipient limit must be between {min} and {max}",
                min = crate::layout::MIN_PADDED_RECIPIENTS,
                max = crate::MAX_RECIPIENTS
            ),
            Self::InvalidLength => {
                f.write_str("file size, encrypted message size or byte range out of bounds")
            }
            Self::InvalidSignature => f.write_str("signature verification failed"),
            Self::Randomness => f.write_str("operating system randomness unavailable"),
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

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
