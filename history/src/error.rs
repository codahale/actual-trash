use crate::SignError;
use std::fmt;

/// Errors producing, verifying or combining statements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Malformed event or invalid signature.
    InvalidEvent,
    /// The supplied key or history belongs to a different identity.
    IdentityMismatch,
    /// The signer failed or returned an invalid signature.
    Signing(SignError),
}

impl From<SignError> for Error {
    fn from(error: SignError) -> Self {
        Self::Signing(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEvent => f.write_str("invalid history event"),
            Self::IdentityMismatch => f.write_str("history identity mismatch"),
            Self::Signing(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Signing(error) => Some(error),
            _ => None,
        }
    }
}
