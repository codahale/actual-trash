use std::{fmt, io};

/// Errors returned by key, signature, and message operations.
#[derive(Debug)]
pub enum Error {
    /// A key is malformed, a stored key could not be unlocked, or no signer was supplied.
    InvalidKey,
    /// Decryption rejected the message or found no acceptable identity pair.
    InvalidMessage,
    /// Invalid recipient list or slot capacity.
    InvalidRecipients,
    /// The passphrase starts with a byte-order mark or its normalized UTF-8
    /// encoding is empty or exceeds `u32::MAX` bytes.
    InvalidPassphrase,
    /// A requested Argon2id cost is outside the stored key format's limits.
    InvalidArgon2Params,
    /// The plaintext or padded frame length is out of bounds.
    InvalidLength,
    /// A detached signature has the wrong length or the signer threshold is invalid or unmet.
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
            Self::InvalidRecipients => f.write_str(
                "expected distinct recipients with 1 to 1024 slots and room for each key",
            ),
            Self::InvalidKey => f.write_str("invalid key"),
            Self::InvalidPassphrase => f.write_str("invalid passphrase"),
            Self::InvalidArgon2Params => f.write_str(
                "Argon2id requires 8192 to 2097152 KiB, 1 to 16 iterations and 1 to 16 lanes",
            ),
            Self::InvalidLength => f.write_str("invalid payload or frame length"),
            Self::InvalidSignature => f.write_str("invalid signature"),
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
