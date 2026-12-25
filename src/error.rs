//! Error types for key, signature, and message operations.
use std::{fmt, io};

/// Errors returned by key, signature, and message operations.
///
/// Encrypted message operations ([`crate::decrypt`], [`crate::authenticate`],
/// [`crate::decrypt_reader`], and their `*_with_options` variants) report all
/// protocol and authentication rejections as the single opaque
/// [`Self::InvalidMessage`] variant. Detached signature operations report empty
/// signer lists as [`Self::InvalidKey`], invalid signatures or indexes as
/// [`Self::InvalidSignature`], and out-of-bounds ranges as
/// [`Self::InvalidLength`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A key, public key set, or encrypted keyring envelope is malformed, a
    /// keyring could not be unlocked, a KEM key window is invalid or full, or
    /// no signer was supplied to a detached verification function.
    InvalidKey,
    /// The encrypted message failed verification, the supplied keys didn't match,
    /// or a receiver or sender list was empty.
    InvalidMessage,
    /// The recipient list is empty, contains duplicate encapsulation keys, real
    /// plus dummy recipients exceed [`crate::MAX_RECIPIENTS`], or a recipient
    /// limit passed to [`crate::DecryptOptions::with_max_recipients`] is outside
    /// `1..=[crate::MAX_RECIPIENTS]`.
    InvalidRecipients,
    /// The passphrase starts with a byte-order mark, is empty, or exceeds
    /// [`crate::MAX_PASSPHRASE_LEN`] bytes.
    InvalidPassphrase,
    /// A setting is outside the range accepted by [`crate::Argon2Params::new`].
    InvalidArgon2Params,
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
                "recipient count or limit must be between 1 and {}, with unique encapsulation keys",
                crate::MAX_RECIPIENTS
            ),
            Self::InvalidKey => f.write_str("missing or invalid key, or incorrect passphrase"),
            Self::InvalidPassphrase => write!(
                f,
                "passphrase is empty, exceeds {} bytes, or starts with a byte-order mark",
                crate::MAX_PASSPHRASE_LEN
            ),
            Self::InvalidArgon2Params => write!(
                f,
                "Argon2id requires {} to {} KiB, {} to {} iterations, and {} to {} lanes",
                crate::Argon2Params::MEMORY_KIB.start(),
                crate::Argon2Params::MEMORY_KIB.end(),
                crate::Argon2Params::ITERATIONS.start(),
                crate::Argon2Params::ITERATIONS.end(),
                crate::Argon2Params::LANES.start(),
                crate::Argon2Params::LANES.end(),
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
