//! Identities, public key hashes and signers shared by Actual Trash Messages and Keys.
//!
//! The `getrandom` feature implements [Signer] for [SigningKey87] using
//! operating system randomness. The Messages crate enables it.
#![forbid(unsafe_code)]

use std::{fmt, str::FromStr};
mod signer;

pub use signer::{PinnedSigner, SignError, Signer};
pub use verified_garbage::mldsa87::{SigningKey87, VerifyingKey87};
use verified_garbage::{hashes::sha512::Sha512, mlkem1024::EncapsulationKey1024};

const MLDSA_HASH_LABEL: &[u8] = b"actual-trash hash:mldsa-key";
const KEM_HASH_LABEL: &[u8] = b"actual-trash hash:kem-key";

/// A 64-byte participant identity, computed as `pkh_mldsa(vk)` (`MESSAGES.md §4.2`).
///
/// Identities let callers identify recipients and acceptable senders compactly
/// without holding the full 2,592-byte `ML-DSA-87` verifying key in advance.
/// Both encrypted messages and detached signatures embed the sender's full
/// [`VerifyingKey87`], so receivers holding only an [`Identity`] can verify
/// signatures and discover the sender's verifying key offline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identity([u8; 64]);

impl Identity {
    /// Size of an identity hash in bytes (`64`).
    pub const SIZE: usize = 64;

    /// Compute the identity hash `pkh_mldsa(vk)` of an `ML-DSA-87` verifying key.
    pub fn from_verifying_key(vk: &VerifyingKey87) -> Self {
        Self(pkh_mldsa_bytes(vk.as_bytes()))
    }

    /// Construct an identity from its raw 64-byte hash.
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Return the raw 64-byte identity hash.
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl From<&VerifyingKey87> for Identity {
    fn from(vk: &VerifyingKey87) -> Self {
        Self::from_verifying_key(vk)
    }
}

impl From<VerifyingKey87> for Identity {
    fn from(vk: VerifyingKey87) -> Self {
        Self::from_verifying_key(&vk)
    }
}

impl From<[u8; 64]> for Identity {
    fn from(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8; 64]> for Identity {
    fn as_ref(&self) -> &[u8; 64] {
        &self.0
    }
}

/// Hash a raw ML-DSA-87 verification key without expanding it.
pub fn pkh_mldsa_bytes(vk_bytes: &[u8; VerifyingKey87::SIZE]) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(MLDSA_HASH_LABEL);
    h.update(vk_bytes);
    h.finalize()
}

/// Compute the unversioned encapsulation key hash.
pub fn pkh_kem(ek: &EncapsulationKey1024) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(KEM_HASH_LABEL);
    h.update(ek.as_bytes());
    h.finalize()
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// The input was not exactly 128 lowercase hexadecimal characters (KEYS.md §4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidIdentity;

impl fmt::Display for InvalidIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected 128 lowercase hexadecimal characters")
    }
}

impl std::error::Error for InvalidIdentity {}

impl FromStr for Identity {
    type Err = InvalidIdentity;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        fn digit(b: u8) -> Result<u8, InvalidIdentity> {
            match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                _ => Err(InvalidIdentity),
            }
        }

        if text.len() != 2 * Self::SIZE {
            return Err(InvalidIdentity);
        }
        let mut bytes = [0; Self::SIZE];
        for (byte, &[hi, lo]) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            *byte = digit(hi)? << 4 | digit(lo)?;
        }
        Ok(Self(bytes))
    }
}
