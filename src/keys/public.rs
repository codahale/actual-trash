//! Signed public key set (`.pub`) encoding and validation (`KEYS.md`).
use std::{fmt, str::FromStr, sync::Arc};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use verified_garbage::mlkem1024::EncapsulationKey1024;

use super::{
    Identity, KemPublicKey, Recipient, SLH_PUBLIC_KEY_SIZE, SLH_SIGNATURE_SIZE,
    decode_base64_variable,
};
use crate::{Error, MAX_KEM_KEYS};

pub(super) const PUB_VERSION: u8 = 1;
pub(super) const PUB_ENTRY_SIZE: usize = EncapsulationKey1024::SIZE + 8 + 8;
pub(super) const PUB_MIN_SIZE: usize = 1 + SLH_PUBLIC_KEY_SIZE + 1 + SLH_SIGNATURE_SIZE;
pub(super) const PUB_MAX_SIZE: usize = PUB_MIN_SIZE + MAX_KEM_KEYS * PUB_ENTRY_SIZE;
pub(super) const PUB_SIG_CTX: &[u8] = b"actual-trash sig:public-key";

const _: () = assert!(PUB_ENTRY_SIZE == 1_584);
const _: () = assert!(PUB_MIN_SIZE == 29_858);
const _: () = assert!(PUB_MAX_SIZE == 433_778);

/// A signed public key set (`.pub`) binding an [`Identity`] to `0..=255` timed
/// `ML-KEM-1024` confidentiality keys (`KEYS.md`).
///
/// Decoding checks canonical unpadded URL-safe base64 framing, FIPS 203
/// encapsulation-key validity, `not_before < not_after`, strict ascending byte
/// order of `ek_j`, and the `SLH-DSA-SHAKE-256s` self-signature. Confirm the
/// 64-byte [`Self::identity`] out of band; verifying the signature authenticates
/// every encapsulation key and validity window in the set.
#[derive(Clone)]
pub struct PublicKeySet(Arc<PublicKeySetInner>);

struct PublicKeySetInner {
    identity: Identity,
    kem_keys: Vec<KemPublicKey>,
    raw: Vec<u8>,
}

impl PartialEq for PublicKeySet {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || self.0.raw == other.0.raw
    }
}

impl Eq for PublicKeySet {}

impl std::hash::Hash for PublicKeySet {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.raw.hash(state);
    }
}

impl fmt::Debug for PublicKeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKeySet")
            .field("identity", &self.0.identity)
            .field("kem_keys", &self.0.kem_keys.len())
            .finish()
    }
}

impl AsRef<Identity> for PublicKeySet {
    fn as_ref(&self) -> &Identity {
        &self.0.identity
    }
}

impl FromStr for PublicKeySet {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        Self::decode(text.as_bytes())
    }
}

impl fmt::Display for PublicKeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

impl PublicKeySet {
    /// Minimum encoded length in bytes (`c = 0` signing-only key set, excluding optional LF).
    pub const MIN_ENCODED_LEN: usize = base64::encoded_len(PUB_MIN_SIZE, false).unwrap();
    /// Maximum encoded length in bytes (`c = 255` KEM keys, excluding optional LF).
    pub const MAX_ENCODED_LEN: usize = base64::encoded_len(PUB_MAX_SIZE, false).unwrap();

    pub(super) fn from_verified_parts(
        identity: Identity,
        kem_keys: Vec<KemPublicKey>,
        raw: Vec<u8>,
    ) -> Self {
        Self(Arc::new(PublicKeySetInner {
            identity,
            kem_keys,
            raw,
        }))
    }

    /// Decode and verify a signed public key set from unpadded URL-safe base64.
    ///
    /// A single trailing `\n` is optional. Other whitespace, including `\r\n`,
    /// is invalid.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if framing, version, entry sorting,
    /// validity windows, encapsulation keys, or the self-signature fail
    /// validation.
    pub fn decode(encoded: &[u8]) -> Result<Self, Error> {
        let raw = decode_base64_variable(encoded, PUB_MIN_SIZE, PUB_MAX_SIZE)?;
        Self::from_raw(raw)
    }

    fn from_raw(raw: Vec<u8>) -> Result<Self, Error> {
        if raw.len() < PUB_MIN_SIZE || raw[0] != PUB_VERSION {
            return Err(Error::InvalidKey);
        }
        let identity = Identity::from_bytes(raw[1..65].try_into().unwrap());
        let count = usize::from(raw[65]);
        let expected_len = PUB_MIN_SIZE + count * PUB_ENTRY_SIZE;
        if raw.len() != expected_len {
            return Err(Error::InvalidKey);
        }
        let body_len = 66 + count * PUB_ENTRY_SIZE;
        let (body, sig_bytes) = raw.split_at(body_len);
        let sig: &[u8; SLH_SIGNATURE_SIZE] = sig_bytes.try_into().unwrap();

        let mut kem_keys = Vec::with_capacity(count);
        let mut prev_ek: Option<&[u8; EncapsulationKey1024::SIZE]> = None;
        let entries = &body[66..];
        for entry in entries.as_chunks::<PUB_ENTRY_SIZE>().0 {
            let ek_bytes: &[u8; EncapsulationKey1024::SIZE] =
                entry[..EncapsulationKey1024::SIZE].try_into().unwrap();
            if let Some(prev) = prev_ek
                && prev >= ek_bytes
            {
                return Err(Error::InvalidKey);
            }
            let not_before = u64::from_be_bytes(
                entry[EncapsulationKey1024::SIZE..EncapsulationKey1024::SIZE + 8]
                    .try_into()
                    .unwrap(),
            );
            let not_after =
                u64::from_be_bytes(entry[EncapsulationKey1024::SIZE + 8..].try_into().unwrap());
            if not_before >= not_after {
                return Err(Error::InvalidKey);
            }
            let ek = EncapsulationKey1024::from_bytes(ek_bytes).map_err(|_| Error::InvalidKey)?;
            prev_ek = Some(ek_bytes);
            kem_keys.push(KemPublicKey {
                recipient: Recipient::from_parts(identity, ek),
                not_before,
                not_after,
            });
        }

        identity
            .verify(body, PUB_SIG_CTX, sig)
            .map_err(|_| Error::InvalidKey)?;

        Ok(Self::from_verified_parts(identity, kem_keys, raw))
    }

    /// Encode this signed public key set as canonical unpadded URL-safe base64
    /// without a trailing newline.
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.0.raw)
    }

    /// Return the 64-byte `SLH-DSA-SHAKE-256s` identity `vk`.
    pub fn identity(&self) -> Identity {
        self.0.identity
    }

    /// Return all timed `ML-KEM-1024` confidentiality keys in ascending `ek` order.
    pub fn kem_keys(&self) -> &[KemPublicKey] {
        &self.0.kem_keys
    }

    /// Return all confidentiality keys active at Unix timestamp `now`
    /// (`not_before <= now < not_after`).
    pub fn active_kem_keys(&self, now: u64) -> impl Iterator<Item = &KemPublicKey> {
        self.0.kem_keys.iter().filter(move |k| k.is_active_at(now))
    }

    /// Return [`Recipient`] targets for every confidentiality key active at `now`.
    pub fn active_recipients(&self, now: u64) -> Vec<Recipient> {
        self.active_kem_keys(now)
            .map(KemPublicKey::recipient)
            .collect()
    }
}
