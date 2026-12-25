//! Identity keys, timed ML-KEM confidentiality keys, signed public key sets,
//! and passphrase/Argon2id primitives for the encrypted secret keyring (§§4.1–4.4).
mod public;
mod secret;
pub(crate) mod storage;
#[cfg(test)]
mod tests;

use std::{fmt, str::FromStr, sync::Arc};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use verified_garbage::{
    hashes::sha512::Sha512,
    kdf::hkdf::Hkdf,
    mlkem1024::EncapsulationKey1024,
    slhdsa_shake_256s::{SigningKey256s, VerifyingKey256s},
};
use zeroize::Zeroizing;

use crate::Error;

pub use public::PublicKeySet;
pub use secret::SecretKey;
pub use storage::{Argon2Params, Passphrase};

pub(crate) const SLH_SIGNATURE_SIZE: usize = VerifyingKey256s::SIGNATURE_SIZE;
pub(crate) const SLH_PUBLIC_KEY_SIZE: usize = VerifyingKey256s::SIZE;
pub(crate) const SLH_SECRET_KEY_SIZE: usize = SigningKey256s::SIZE;
pub(crate) const SLH_SEED_SIZE: usize = SigningKey256s::SEED_SIZE;
pub(crate) const KEM_SEED_SIZE: usize = 64;

const _: () = assert!(SLH_PUBLIC_KEY_SIZE == 64);
const _: () = assert!(SLH_SECRET_KEY_SIZE == 128);
const _: () = assert!(SLH_SEED_SIZE == 96);
const _: () = assert!(SLH_SIGNATURE_SIZE == 29_792);

const KEM_HASH_LABEL: &[u8] = b"actual-trash hash:kem-key";

pub(crate) fn hkdf_expand<const N: usize>(hkdf: &Hkdf<Sha512>, info: &[u8]) -> Zeroizing<[u8; N]> {
    const { assert!(N <= 255 * Sha512::OUTPUT_SIZE) };
    let mut material = Zeroizing::new([0; N]);
    hkdf.expand(info, &mut *material).unwrap();
    material
}

pub(crate) fn pkh_kem(ek: &EncapsulationKey1024) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(KEM_HASH_LABEL);
    h.update(ek.as_bytes());
    h.finalize()
}

pub(super) fn decode_base64_variable(
    encoded: &[u8],
    min_raw: usize,
    max_raw: usize,
) -> Result<Vec<u8>, Error> {
    let encoded = encoded.strip_suffix(b"\n").unwrap_or(encoded);
    let min_enc = base64::encoded_len(min_raw, false).unwrap();
    let max_enc = base64::encoded_len(max_raw, false).unwrap();
    if !(min_enc..=max_enc).contains(&encoded.len()) {
        return Err(Error::InvalidKey);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| Error::InvalidKey)?;
    if !(min_raw..=max_raw).contains(&decoded.len()) {
        return Err(Error::InvalidKey);
    }
    Ok(decoded)
}

/// A 64-byte `SLH-DSA-SHAKE-256s` participant identity (`vk`, §4.1).
///
/// Confirm a participant's complete 64-byte identity out of band; a verified
/// [`PublicKeySet`] binds all of its rotating ML-KEM encapsulation keys to
/// this identity.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Identity([u8; SLH_PUBLIC_KEY_SIZE]);

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity(")?;
        for byte in &self.0[..8] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("…)")
    }
}

impl AsRef<Identity> for Identity {
    fn as_ref(&self) -> &Identity {
        self
    }
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for Identity {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Self::from_hex(s)
    }
}

impl Identity {
    /// Length of an identity verification key in bytes (`64`).
    pub const SIZE: usize = SLH_PUBLIC_KEY_SIZE;

    /// Construct an identity from its raw 64-byte `SLH-DSA-SHAKE-256s`
    /// verification key (`PK.seed ‖ PK.root`).
    pub const fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self(bytes)
    }

    /// Return the raw 64-byte `SLH-DSA-SHAKE-256s` verification key.
    pub const fn as_bytes(&self) -> &[u8; Self::SIZE] {
        &self.0
    }

    /// Encode this 64-byte identity as 128 lowercase ASCII hex characters.
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(Self::SIZE * 2);
        for &byte in &self.0 {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        out
    }

    /// Parse a 128-character ASCII hex string (case-insensitive) into an [`Identity`].
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if `hex` is not 128 ASCII hex digits.
    pub fn from_hex(hex: &str) -> Result<Self, Error> {
        if hex.len() != Self::SIZE * 2 || !hex.is_ascii() {
            return Err(Error::InvalidKey);
        }
        let mut bytes = [0u8; Self::SIZE];
        for (dst, &[hi_b, lo_b]) in bytes.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
            let hi = hex_nibble(hi_b).ok_or(Error::InvalidKey)?;
            let lo = hex_nibble(lo_b).ok_or(Error::InvalidKey)?;
            *dst = (hi << 4) | lo;
        }
        Ok(Self(bytes))
    }

    pub(crate) fn verify(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8; SLH_SIGNATURE_SIZE],
    ) -> Result<(), Error> {
        VerifyingKey256s::from_bytes(&self.0)
            .verify(msg, ctx, sig)
            .map_err(|_| Error::InvalidSignature)
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// A recipient target `(vk_R, ek_R)` for encrypted messages (§§2.1, 6.1).
///
/// Obtain recipient targets from a validated [`PublicKeySet`] (via
/// [`PublicKeySet::active_recipients`] or [`KemPublicKey::recipient`]) or from
/// your own [`SecretKey::active_recipients`]. Clones share the underlying
/// encapsulation key and cached `pkh_kem(ek_R)` digest.
#[derive(Clone)]
pub struct Recipient(Arc<RecipientInner>);

struct RecipientInner {
    identity: Identity,
    ek: EncapsulationKey1024,
    pkh_kem: [u8; 64],
}

impl PartialEq for Recipient {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
            || (self.0.identity == other.0.identity
                && self.0.pkh_kem == other.0.pkh_kem
                && self.0.ek == other.0.ek)
    }
}

impl Eq for Recipient {}

impl std::hash::Hash for Recipient {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.identity.hash(state);
        state.write(&self.0.pkh_kem);
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recipient")
            .field("identity", &self.0.identity)
            .field("kem_hash_prefix", &&self.0.pkh_kem[..8])
            .finish()
    }
}

impl Recipient {
    /// Length of an `ML-KEM-1024` encapsulation key in bytes (`1,568`).
    pub const ENCAPSULATION_KEY_SIZE: usize = EncapsulationKey1024::SIZE;

    pub(crate) fn from_parts(identity: Identity, ek: EncapsulationKey1024) -> Self {
        let pkh = pkh_kem(&ek);
        Self(Arc::new(RecipientInner {
            identity,
            ek,
            pkh_kem: pkh,
        }))
    }

    /// Construct a recipient target from an [`Identity`] and a raw 1,568-byte
    /// `ML-KEM-1024` encapsulation key, validating the key per FIPS 203 §7.2.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if `ek_bytes` fails the FIPS 203 §7.2
    /// encapsulation-key check.
    pub fn from_bytes(
        identity: Identity,
        ek_bytes: &[u8; Self::ENCAPSULATION_KEY_SIZE],
    ) -> Result<Self, Error> {
        let ek = EncapsulationKey1024::from_bytes(ek_bytes).map_err(|_| Error::InvalidKey)?;
        Ok(Self::from_parts(identity, ek))
    }

    /// Return the recipient's 64-byte identity `vk_R`.
    pub fn identity(&self) -> Identity {
        self.0.identity
    }

    /// Return the raw 1,568-byte `ML-KEM-1024` encapsulation key `ek_R`.
    pub fn encapsulation_key_bytes(&self) -> &[u8; Self::ENCAPSULATION_KEY_SIZE] {
        self.0.ek.as_bytes()
    }

    /// Return `pkh_kem(ek_R) = SHA-512("actual-trash hash:kem-key" ‖ ek_R)`.
    pub fn kem_key_hash(&self) -> &[u8; 64] {
        &self.0.pkh_kem
    }

    pub(crate) fn ek(&self) -> &EncapsulationKey1024 {
        &self.0.ek
    }
}

/// A timed `ML-KEM-1024` encapsulation key inside a [`PublicKeySet`] (§4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemPublicKey {
    pub(super) recipient: Recipient,
    pub(super) not_before: u64,
    pub(super) not_after: u64,
}

impl KemPublicKey {
    /// Inclusive start of the validity window (Unix timestamp, seconds).
    pub const fn not_before(&self) -> u64 {
        self.not_before
    }

    /// Exclusive end of the validity window (Unix timestamp, seconds).
    pub const fn not_after(&self) -> u64 {
        self.not_after
    }

    /// Return `true` if `not_before <= now < not_after` (§4.2).
    pub const fn is_active_at(&self, now: u64) -> bool {
        self.not_before <= now && now < self.not_after
    }

    /// Return `pkh_kem(ek) = SHA-512("actual-trash hash:kem-key" ‖ ek)`.
    pub fn kem_key_hash(&self) -> &[u8; 64] {
        self.recipient.kem_key_hash()
    }

    /// Return the raw 1,568-byte `ML-KEM-1024` encapsulation key `ek`.
    pub fn encapsulation_key_bytes(&self) -> &[u8; Recipient::ENCAPSULATION_KEY_SIZE] {
        self.recipient.encapsulation_key_bytes()
    }

    /// Return the [`Recipient`] target `(vk, ek)` for [`crate::encrypt`].
    pub fn recipient(&self) -> Recipient {
        self.recipient.clone()
    }
}
