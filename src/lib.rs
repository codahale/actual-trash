//! Actual Trash v1 file cryptography.
#![forbid(unsafe_code)]

mod dem;
mod digest;
mod error;
mod keys;
mod signature;
mod signcryption;

pub use error::Error;
pub use keys::{PreparedPassphrase, PublicKey, SecretKey};
pub use signature::{SIGNATURE_SIZE, verify};
pub use signcryption::{Identities, decrypt, decrypt_seekable, encrypt};

const SEGMENT_SIZE: usize = 1 << 20;

#[cfg(test)]
mod vectors;
