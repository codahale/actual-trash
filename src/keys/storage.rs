//! Passphrase handling, Argon2id parameters, and at-rest key framing (§4.3).
use std::{
    fmt,
    ops::{Range, RangeInclusive},
};

use subtle::ConstantTimeEq;
use verified_garbage::{
    aead::aes_gcm::AesGcm,
    error::PasswordHashError,
    hashes::sha512::Sha512,
    kdf::{argon2, hkdf::Hkdf},
};
use zeroize::Zeroizing;

use super::{KEM_SEED_SIZE, SLH_SECRET_KEY_SIZE, decode_base64_variable, hkdf_expand};
use crate::{Error, MAX_KEM_KEYS, MAX_PASSPHRASE_LEN};

pub(super) const STORED_KEY_VERSION: u8 = 1;
pub(super) const VERSION: usize = 0;
pub(super) const MEMORY_KIB: Range<usize> = 1..5;
pub(super) const ITERATIONS: Range<usize> = MEMORY_KIB.end..MEMORY_KIB.end + 4;
pub(super) const LANES: Range<usize> = ITERATIONS.end..ITERATIONS.end + 4;
pub(super) const SALT: Range<usize> = LANES.end..LANES.end + 16;
pub(super) const HEADER: Range<usize> = 0..SALT.end;
pub(super) const KEY_COMMITMENT: Range<usize> = HEADER.end..HEADER.end + 64;
pub(super) const AD: Range<usize> = 0..KEY_COMMITMENT.end;
pub(super) const KEM_RECORD_SIZE: usize = KEM_SEED_SIZE + 8 + 8;
pub(super) const STORED_MIN_PLAIN: usize = SLH_SECRET_KEY_SIZE + 1;
pub(super) const STORED_MIN_SIZE: usize = AD.end + STORED_MIN_PLAIN + AesGcm::TAG_SIZE;
pub(super) const STORED_MAX_SIZE: usize = STORED_MIN_SIZE + MAX_KEM_KEYS * KEM_RECORD_SIZE;
const STORED_KEY_LABEL: &[u8] = b"actual-trash kdf:stored-key";

const _: () = assert!(HEADER.end == 29);
const _: () = assert!(KEM_RECORD_SIZE == 80);
const _: () = assert!(STORED_MIN_SIZE == 238);
const _: () = assert!(STORED_MAX_SIZE == 20_638);

pub(super) fn decode_stored_bytes(encoded: &[u8]) -> Result<Vec<u8>, Error> {
    let bytes = decode_base64_variable(encoded, STORED_MIN_SIZE, STORED_MAX_SIZE)?;
    if !(bytes.len() - STORED_MIN_SIZE).is_multiple_of(KEM_RECORD_SIZE) {
        return Err(Error::InvalidKey);
    }
    Ok(bytes)
}

/// Settings that control the cost of trying a passphrase on a stored key.
///
/// [`super::SecretKey::encrypt`] uses the default of 65,536 KiB (64 MiB) of
/// memory, 3 passes, and 4 lanes. Pass custom settings to
/// [`super::SecretKey::encrypt_with_params`] when saving the key.
/// [`super::SecretKey::decrypt`] reads them back automatically.
///
/// # Examples
///
/// ```
/// use actual_trash::{Argon2Params, Passphrase, SecretKey};
///
/// let params = Argon2Params::new(32_768, 2, 1)?;
/// let key = SecretKey::generate_signing_only()?;
/// let passphrase = Passphrase::new("example only")?;
/// let stored = key.encrypt_with_params(&passphrase, params)?;
/// assert_eq!(SecretKey::encrypted_params(stored.as_bytes())?, params);
/// # Ok::<(), actual_trash::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params(argon2::Params);

impl Argon2Params {
    /// Accepted total memory cost range in KiB (`32_768..=524_288`, or 32–512 MiB).
    pub const MEMORY_KIB: RangeInclusive<u32> = 32_768..=524_288;
    /// Accepted pass count range (`2..=8`).
    pub const ITERATIONS: RangeInclusive<u32> = 2..=8;
    /// Accepted lane count range (`1..=16`).
    pub const LANES: RangeInclusive<u32> = 1..=16;

    /// Choose the total memory in KiB, the number of passes over that
    /// memory, and the number of Argon2id lanes.
    ///
    /// # Errors
    /// Returns [`Error::InvalidArgon2Params`] if `memory_kib` is outside
    /// [`Self::MEMORY_KIB`], `iterations` is outside [`Self::ITERATIONS`],
    /// or `lanes` is outside [`Self::LANES`].
    pub fn new(memory_kib: u32, iterations: u32, lanes: u32) -> Result<Self, Error> {
        if !Self::MEMORY_KIB.contains(&memory_kib)
            || !Self::ITERATIONS.contains(&iterations)
            || !Self::LANES.contains(&lanes)
        {
            return Err(Error::InvalidArgon2Params);
        }
        Ok(Self(argon2::Params {
            variant: argon2::Variant::Argon2id,
            memory_kib,
            iterations,
            lanes,
        }))
    }

    /// Requested memory cost in KiB across all lanes.
    pub fn memory_kib(self) -> u32 {
        self.0.memory_kib
    }

    /// Number of passes over memory.
    pub fn iterations(self) -> u32 {
        self.0.iterations
    }

    /// Argon2id lane count. The current implementation processes lanes serially.
    pub fn lanes(self) -> u32 {
        self.0.lanes
    }

    pub(super) fn write_to(self, header: &mut [u8]) {
        header[VERSION] = STORED_KEY_VERSION;
        header[MEMORY_KIB].copy_from_slice(&self.memory_kib().to_be_bytes());
        header[ITERATIONS].copy_from_slice(&self.iterations().to_be_bytes());
        header[LANES].copy_from_slice(&self.lanes().to_be_bytes());
    }

    pub(super) fn read_from(header: &[u8]) -> Result<Self, Error> {
        if header[VERSION] != STORED_KEY_VERSION {
            return Err(Error::InvalidKey);
        }
        Self::new(
            u32::from_be_bytes(header[MEMORY_KIB].try_into().unwrap()),
            u32::from_be_bytes(header[ITERATIONS].try_into().unwrap()),
            u32::from_be_bytes(header[LANES].try_into().unwrap()),
        )
        .map_err(|_| Error::InvalidKey)
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::new(65536, 3, 4).unwrap()
    }
}

/// A passphrase for protecting and unlocking a stored [`super::SecretKey`].
///
/// The passphrase buffer is zeroized on drop, [`PartialEq`] compares bytes in
/// constant time, and [`Debug`](fmt::Debug) output is redacted.
pub struct Passphrase(Zeroizing<String>);

impl PartialEq for Passphrase {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }
}

impl Eq for Passphrase {}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase { .. }")
    }
}

impl Passphrase {
    /// Validate a passphrase using its raw UTF-8 bytes without Unicode
    /// normalization, trimming, or case folding.
    ///
    /// # Errors
    /// Returns [`Error::InvalidPassphrase`] for an initial byte-order mark or
    /// a UTF-8 byte length outside `1..=MAX_PASSPHRASE_LEN` (4096 bytes).
    pub fn new(text: &str) -> Result<Self, Error> {
        if text.starts_with('\u{feff}') || !(1..=MAX_PASSPHRASE_LEN).contains(&text.len()) {
            return Err(Error::InvalidPassphrase);
        }
        Ok(Self(Zeroizing::new(text.to_owned())))
    }

    /// Return the raw UTF-8 bytes of the validated passphrase.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    #[cfg(test)]
    pub(super) fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub(super) fn derive_stored_key(
        &self,
        params: Argon2Params,
        header: &[u8],
    ) -> Result<(Zeroizing<[u8; 64]>, AesGcm), Error> {
        let salt: &[u8; 16] = header[SALT].try_into().unwrap();
        let mut ikm = Zeroizing::new([0; 32]);
        argon2::derive(
            &params.0,
            self.0.as_bytes(),
            salt,
            params.memory_kib() as usize * 1024,
            &mut *ikm,
        )
        .map_err(|err| {
            debug_assert_eq!(err, PasswordHashError::AllocationFailed);
            Error::Cryptography
        })?;
        let mut info = [0; STORED_KEY_LABEL.len() + HEADER.end];
        info[..STORED_KEY_LABEL.len()].copy_from_slice(STORED_KEY_LABEL);
        info[STORED_KEY_LABEL.len()..].copy_from_slice(header);
        let derived = hkdf_expand::<96>(&Hkdf::<Sha512>::new(None, &*ikm), &info);
        let kcm = Zeroizing::new(derived[..64].try_into().unwrap());
        let kw: &[u8; 32] = derived[64..].try_into().unwrap();
        Ok((kcm, AesGcm::new(kw).unwrap()))
    }
}
