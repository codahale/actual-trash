//! Actual Trash v1 file cryptography.
#![forbid(unsafe_code)]

// Only the authenticated message operations will expose the DEM.
#[cfg_attr(not(test), expect(dead_code, reason = "awaiting signcryption"))]
mod dem;
mod digest;
mod error;
mod keys;
mod signature;

pub use error::Error;
pub use keys::{PreparedPassphrase, PublicKey, SecretKey};
pub use signature::{SIGNATURE_SIZE, verify};

const SEGMENT_SIZE: usize = 1 << 20;

#[cfg(test)]
mod vectors;
