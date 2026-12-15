use std::{fmt, io};

#[derive(Debug)]
pub enum Error {
    InvalidKey,
    InvalidMessage,
    InvalidRecipients,
    InvalidPassphrase,
    InvalidLength,
    InvalidSignature,
    Randomness,
    Cryptography,
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMessage => f.write_str("message rejected"),
            Self::InvalidRecipients => f.write_str("expected 1 to 1024 distinct recipient keys"),
            Self::InvalidKey => f.write_str("invalid key"),
            Self::InvalidPassphrase => f.write_str("invalid prepared passphrase"),
            Self::InvalidLength => f.write_str("invalid payload length"),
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
