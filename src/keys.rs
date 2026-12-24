//! Identity keys, timed ML-KEM confidentiality keys, signed public key sets, and
//! passphrase-protected secret key sets (§§4.1–4.4).
use std::{
    collections::HashSet,
    fmt,
    ops::{Range, RangeInclusive},
    str::FromStr,
    sync::{Arc, OnceLock},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use verified_garbage::{
    aead::aes_gcm::AesGcm,
    error::{PasswordHashError, SlhDsaError},
    hashes::sha512::Sha512,
    kdf::{argon2, hkdf::Hkdf},
    mlkem1024::{DecapsulationKey1024, EncapsulationKey1024},
    slhdsa_shake_256s::{SigningKey256s, VerifyingKey256s},
};
use zeroize::Zeroizing;

use crate::{Error, MAX_KEM_KEYS, MAX_PASSPHRASE_LEN};

pub(crate) const SLH_SIGNATURE_SIZE: usize = VerifyingKey256s::SIGNATURE_SIZE;
pub(crate) const SLH_PUBLIC_KEY_SIZE: usize = VerifyingKey256s::SIZE;
pub(crate) const SLH_SECRET_KEY_SIZE: usize = SigningKey256s::SIZE;
pub(crate) const SLH_SEED_SIZE: usize = SigningKey256s::SEED_SIZE;
pub(crate) const KEM_SEED_SIZE: usize = 64;

const PUB_VERSION: u8 = 1;
const PUB_ENTRY_SIZE: usize = EncapsulationKey1024::SIZE + 8 + 8;
const PUB_MIN_SIZE: usize = 1 + SLH_PUBLIC_KEY_SIZE + 1 + SLH_SIGNATURE_SIZE;
const PUB_MAX_SIZE: usize = PUB_MIN_SIZE + MAX_KEM_KEYS * PUB_ENTRY_SIZE;

const STORED_KEY_VERSION: u8 = 1;
const VERSION: usize = 0;
const MEMORY_KIB: Range<usize> = 1..5;
const ITERATIONS: Range<usize> = MEMORY_KIB.end..MEMORY_KIB.end + 4;
const LANES: Range<usize> = ITERATIONS.end..ITERATIONS.end + 4;
const SALT: Range<usize> = LANES.end..LANES.end + 16;
const HEADER: Range<usize> = 0..SALT.end;
const KEY_COMMITMENT: Range<usize> = HEADER.end..HEADER.end + 64;
const AD: Range<usize> = 0..KEY_COMMITMENT.end;
const KEM_RECORD_SIZE: usize = KEM_SEED_SIZE + 8 + 8;
const STORED_MIN_PLAIN: usize = SLH_SECRET_KEY_SIZE + 1;
const STORED_MIN_SIZE: usize = AD.end + STORED_MIN_PLAIN + AesGcm::TAG_SIZE;
const STORED_MAX_SIZE: usize = STORED_MIN_SIZE + MAX_KEM_KEYS * KEM_RECORD_SIZE;

const _: () = assert!(SLH_PUBLIC_KEY_SIZE == 64);
const _: () = assert!(SLH_SECRET_KEY_SIZE == 128);
const _: () = assert!(SLH_SEED_SIZE == 96);
const _: () = assert!(SLH_SIGNATURE_SIZE == 29_792);
const _: () = assert!(PUB_ENTRY_SIZE == 1_584);
const _: () = assert!(PUB_MIN_SIZE == 29_858);
const _: () = assert!(PUB_MAX_SIZE == 433_778);
const _: () = assert!(HEADER.end == 29);
const _: () = assert!(KEM_RECORD_SIZE == 80);
const _: () = assert!(STORED_MIN_SIZE == 238);
const _: () = assert!(STORED_MAX_SIZE == 20_638);

const KEM_HASH_LABEL: &[u8] = b"actual-trash hash:kem-key";
const PUB_SIG_CTX: &[u8] = b"actual-trash sig:public-key";
const STORED_KEY_LABEL: &[u8] = b"actual-trash kdf:stored-key";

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

fn decode_base64_variable(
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
    pub(crate) fn from_parts(identity: Identity, ek: EncapsulationKey1024) -> Self {
        let pkh = pkh_kem(&ek);
        Self(Arc::new(RecipientInner {
            identity,
            ek,
            pkh_kem: pkh,
        }))
    }

    /// Return the recipient's 64-byte identity `vk_R`.
    pub fn identity(&self) -> Identity {
        self.0.identity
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
    recipient: Recipient,
    not_before: u64,
    not_after: u64,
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

    /// Return the [`Recipient`] target `(vk, ek)` for [`crate::encrypt`].
    pub fn recipient(&self) -> Recipient {
        self.recipient.clone()
    }
}

/// A signed public key set (`.pub`) binding an [`Identity`] to `0..=255` timed
/// `ML-KEM-1024` confidentiality keys (§4.2).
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

        Ok(Self(Arc::new(PublicKeySetInner {
            identity,
            kem_keys,
            raw,
        })))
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

/// Settings that control the cost of trying a passphrase on a stored key.
///
/// [`SecretKey::encrypt`] uses the default of 65,536 KiB (64 MiB) of memory,
/// 3 passes, and 4 lanes. Pass custom settings to
/// [`SecretKey::encrypt_with_params`] when saving the key.
/// [`SecretKey::decrypt`] reads them back automatically.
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

    fn write_to(self, header: &mut [u8]) {
        header[VERSION] = STORED_KEY_VERSION;
        header[MEMORY_KIB].copy_from_slice(&self.memory_kib().to_be_bytes());
        header[ITERATIONS].copy_from_slice(&self.iterations().to_be_bytes());
        header[LANES].copy_from_slice(&self.lanes().to_be_bytes());
    }

    fn read_from(header: &[u8]) -> Result<Self, Error> {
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

struct SecretKemKey {
    seed: Zeroizing<[u8; KEM_SEED_SIZE]>,
    not_before: u64,
    not_after: u64,
    expanded: OnceLock<(DecapsulationKey1024, Recipient)>,
}

impl SecretKemKey {
    fn new(seed: Zeroizing<[u8; KEM_SEED_SIZE]>, not_before: u64, not_after: u64) -> Self {
        Self {
            seed,
            not_before,
            not_after,
            expanded: OnceLock::new(),
        }
    }

    fn expand(&self, identity: Identity) -> Result<&(DecapsulationKey1024, Recipient), Error> {
        if let Some(pair) = self.expanded.get() {
            return Ok(pair);
        }
        let dk = DecapsulationKey1024::from_seed(&self.seed).map_err(|_| Error::Cryptography)?;
        let recipient = Recipient::from_parts(identity, dk.encapsulation_key().clone());
        Ok(self.expanded.get_or_init(|| (dk, recipient)))
    }
}

/// A participant's secret key set (`.key`): one `SLH-DSA-SHAKE-256s` identity
/// signing key and `0..=255` independent, timed `ML-KEM-1024` confidentiality
/// keys (§§4.1, 4.3).
///
/// ML-KEM seeds are expanded lazily on demand so signing operations never pay
/// for ML-KEM key generation. Secret material is zeroized on drop, and
/// [`Debug`](fmt::Debug) output is redacted.
pub struct SecretKey(Box<SecretKeyInner>);

struct SecretKeyInner {
    sk: SigningKey256s,
    identity: Identity,
    kem_keys: Vec<SecretKemKey>,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey { .. }")
    }
}

impl AsRef<Identity> for SecretKey {
    fn as_ref(&self) -> &Identity {
        &self.0.identity
    }
}

fn decode_stored_bytes(encoded: &[u8]) -> Result<Vec<u8>, Error> {
    let bytes = decode_base64_variable(encoded, STORED_MIN_SIZE, STORED_MAX_SIZE)?;
    if !(bytes.len() - STORED_MIN_SIZE).is_multiple_of(KEM_RECORD_SIZE) {
        return Err(Error::InvalidKey);
    }
    Ok(bytes)
}

impl SecretKey {
    /// Minimum encrypted key encoding length in bytes (`c = 0`, excluding optional LF).
    pub const MIN_ENCRYPTED_LEN: usize = base64::encoded_len(STORED_MIN_SIZE, false).unwrap();
    /// Maximum encrypted key encoding length in bytes (`c = 255`, excluding optional LF).
    pub const MAX_ENCRYPTED_LEN: usize = base64::encoded_len(STORED_MAX_SIZE, false).unwrap();

    /// Generate a new signing-only identity key (`c = 0` confidentiality keys)
    /// using operating system randomness (§4.1).
    ///
    /// # Errors
    /// Returns [`Error::Randomness`] if operating system randomness fails.
    pub fn generate_signing_only() -> Result<Self, Error> {
        let sk = SigningKey256s::generate().map_err(|_| Error::Randomness)?;
        Ok(Self::from_signing_key(sk, Vec::new()))
    }

    /// Generate a new identity key together with one initial `ML-KEM-1024`
    /// confidentiality key valid for `[not_before, not_after)` (§4.1).
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if `not_before >= not_after`,
    /// [`Error::Randomness`] if OS randomness fails, or [`Error::Cryptography`]
    /// if key generation fails.
    pub fn generate(not_before: u64, not_after: u64) -> Result<Self, Error> {
        if not_before >= not_after {
            return Err(Error::InvalidKey);
        }
        let mut key = Self::generate_signing_only()?;
        key.add_kem_key(not_before, not_after)?;
        Ok(key)
    }

    /// Derive a signing-only identity key from a 96-byte FIPS 205 seed
    /// (`SK.seed ‖ SK.prf ‖ PK.seed`).
    pub fn from_slh_seed(seed: &[u8; SLH_SEED_SIZE]) -> Self {
        let sk = SigningKey256s::from_seed(seed);
        Self::from_signing_key(sk, Vec::new())
    }

    /// Import a raw 128-byte FIPS 205 `SLH-DSA-SHAKE-256s` secret key
    /// (`SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`), verifying that `PK.root` is
    /// consistent with `(SK.seed, PK.seed)` (§4.3).
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if `PK.root` does not match the key
    /// derived from `sk[0..96]`.
    pub fn from_raw_slh_key(sk_bytes: &[u8; SLH_SECRET_KEY_SIZE]) -> Result<Self, Error> {
        let seed: &[u8; SLH_SEED_SIZE] = sk_bytes[..SLH_SEED_SIZE].try_into().unwrap();
        let derived = SigningKey256s::from_seed(seed);
        if !bool::from(derived.as_bytes().ct_eq(sk_bytes)) {
            return Err(Error::InvalidKey);
        }
        Ok(Self::from_signing_key(derived, Vec::new()))
    }

    fn from_signing_key(sk: SigningKey256s, kem_keys: Vec<SecretKemKey>) -> Self {
        let identity = Identity::from_bytes(*sk.verifying_key().as_bytes());
        Self(Box::new(SecretKeyInner {
            sk,
            identity,
            kem_keys,
        }))
    }

    /// Return the 64-byte `SLH-DSA-SHAKE-256s` identity `vk`.
    pub fn identity(&self) -> Identity {
        self.0.identity
    }

    /// Return the number of stored `ML-KEM-1024` confidentiality keys (`0..=255`).
    pub fn kem_key_count(&self) -> usize {
        self.0.kem_keys.len()
    }

    /// Generate and add a fresh `ML-KEM-1024` confidentiality key with validity
    /// window `[not_before, not_after)`.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if `not_before >= not_after` or the key
    /// set already holds [`crate::MAX_KEM_KEYS`] keys, [`Error::Randomness`] if
    /// OS randomness fails, or [`Error::Cryptography`] if ML-KEM key generation
    /// fails.
    pub fn add_kem_key(&mut self, not_before: u64, not_after: u64) -> Result<KemPublicKey, Error> {
        let mut seed = Zeroizing::new([0u8; KEM_SEED_SIZE]);
        getrandom::fill(&mut *seed).map_err(|_| Error::Randomness)?;
        self.add_kem_seed(&seed, not_before, not_after)
    }

    /// Add an `ML-KEM-1024` confidentiality key from a 64-byte FIPS 203 seed
    /// `d ‖ z` with validity window `[not_before, not_after)`.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if `not_before >= not_after`, the key set
    /// already holds [`crate::MAX_KEM_KEYS`] keys, or another stored key uses
    /// the same 32-byte `d` seed (`seed[0..32]`).
    pub fn add_kem_seed(
        &mut self,
        seed: &[u8; KEM_SEED_SIZE],
        not_before: u64,
        not_after: u64,
    ) -> Result<KemPublicKey, Error> {
        if not_before >= not_after || self.0.kem_keys.len() >= MAX_KEM_KEYS {
            return Err(Error::InvalidKey);
        }
        let d = &seed[..32];
        if self.0.kem_keys.iter().any(|k| &k.seed[..32] == d) {
            return Err(Error::InvalidKey);
        }
        let record = SecretKemKey::new(Zeroizing::new(*seed), not_before, not_after);
        let (_, recipient) = record.expand(self.0.identity)?;
        let pub_key = KemPublicKey {
            recipient: recipient.clone(),
            not_before,
            not_after,
        };
        self.0.kem_keys.push(record);
        Ok(pub_key)
    }

    /// Remove the confidentiality key matching `kem_key_hash` (`pkh_kem(ek)`).
    /// Returns `true` if a key was removed.
    pub fn remove_kem_key(&mut self, kem_key_hash: &[u8; 64]) -> Result<bool, Error> {
        let identity = self.0.identity;
        for i in 0..self.0.kem_keys.len() {
            let (_, recipient) = self.0.kem_keys[i].expand(identity)?;
            if recipient.kem_key_hash() == kem_key_hash {
                self.0.kem_keys.remove(i);
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Remove all stored confidentiality keys that have expired at `now`
    /// (`now >= not_after`), returning the number removed.
    pub fn prune_expired(&mut self, now: u64) -> usize {
        let before = self.0.kem_keys.len();
        self.0.kem_keys.retain(|k| now < k.not_after);
        before - self.0.kem_keys.len()
    }

    /// Return [`Recipient`] targets for every stored confidentiality key active
    /// at Unix timestamp `now` (`not_before <= now < not_after`).
    pub fn active_recipients(&self, now: u64) -> Result<Vec<Recipient>, Error> {
        let mut out = Vec::new();
        for record in &self.0.kem_keys {
            if record.not_before <= now && now < record.not_after {
                let (_, recipient) = record.expand(self.0.identity)?;
                out.push(recipient.clone());
            }
        }
        Ok(out)
    }

    /// Build and sign this participant's [`PublicKeySet`] (`.pub`, §4.2).
    ///
    /// Entries are sorted canonically in ascending lexicographical `ek` byte
    /// order and signed with hedged `SLH-DSA-SHAKE-256s` under context
    /// `"actual-trash sig:public-key"`.
    ///
    /// # Errors
    /// Returns [`Error::Randomness`] if signing randomness fails or
    /// [`Error::Cryptography`] if key expansion or signing fails.
    pub fn public_key_set(&self) -> Result<PublicKeySet, Error> {
        self.build_public_key_set(None)
    }

    fn build_public_key_set(&self, test_rnd: Option<&[u8; 32]>) -> Result<PublicKeySet, Error> {
        let mut entries: Vec<(Recipient, u64, u64)> = Vec::with_capacity(self.0.kem_keys.len());
        for record in &self.0.kem_keys {
            let (_, recipient) = record.expand(self.0.identity)?;
            entries.push((recipient.clone(), record.not_before, record.not_after));
        }
        entries.sort_unstable_by(|a, b| a.0.ek().as_bytes().cmp(b.0.ek().as_bytes()));
        if entries
            .windows(2)
            .any(|pair| pair[0].0.ek().as_bytes() == pair[1].0.ek().as_bytes())
        {
            return Err(Error::InvalidKey);
        }

        let body_len = 66 + entries.len() * PUB_ENTRY_SIZE;
        let mut raw = Vec::with_capacity(body_len + SLH_SIGNATURE_SIZE);
        raw.push(PUB_VERSION);
        raw.extend_from_slice(self.0.identity.as_bytes());
        raw.push(entries.len() as u8);
        let mut kem_keys = Vec::with_capacity(entries.len());
        for (recipient, not_before, not_after) in entries {
            raw.extend_from_slice(recipient.ek().as_bytes());
            raw.extend_from_slice(&not_before.to_be_bytes());
            raw.extend_from_slice(&not_after.to_be_bytes());
            kem_keys.push(KemPublicKey {
                recipient,
                not_before,
                not_after,
            });
        }

        let sig = match test_rnd {
            Some(rnd) => self
                .0
                .sk
                .sign_with_randomness(&raw, PUB_SIG_CTX, rnd)
                .map_err(|_| Error::Cryptography)?,
            None => self.sign_bytes(&raw, PUB_SIG_CTX)?,
        };
        raw.extend_from_slice(&sig);

        Ok(PublicKeySet(Arc::new(PublicKeySetInner {
            identity: self.0.identity,
            kem_keys,
            raw,
        })))
    }

    pub(crate) fn receiver_entries(
        &self,
    ) -> Result<Vec<(&DecapsulationKey1024, &Recipient)>, Error> {
        let mut out = Vec::with_capacity(self.0.kem_keys.len());
        for record in &self.0.kem_keys {
            let (dk, recipient) = record.expand(self.0.identity)?;
            out.push((dk, recipient));
        }
        Ok(out)
    }

    pub(crate) fn sign_bytes(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; SLH_SIGNATURE_SIZE], Error> {
        debug_assert!(context.len() <= u8::MAX as usize);
        self.0.sk.sign(message, context).map_err(|err| match err {
            SlhDsaError::Randomness => Error::Randomness,
            SlhDsaError::ContextTooLong => Error::Cryptography,
        })
    }

    #[cfg(test)]
    pub(crate) fn sign_bytes_with_rnd(
        &self,
        message: &[u8],
        context: &[u8],
        rnd: &[u8; 32],
    ) -> [u8; SLH_SIGNATURE_SIZE] {
        self.0
            .sk
            .sign_with_randomness(message, context, rnd)
            .unwrap()
    }

    /// Return a passphrase-protected copy of this secret key set as text (§4.3).
    ///
    /// # Errors
    /// Returns [`Error::Randomness`] if salt generation fails or
    /// [`Error::Cryptography`] if key derivation fails.
    pub fn encrypt(&self, passphrase: &Passphrase) -> Result<String, Error> {
        self.encrypt_with_params(passphrase, Argon2Params::default())
    }

    /// Protect this secret key set with a passphrase and custom Argon2id settings.
    ///
    /// # Errors
    /// Returns [`Error::Randomness`] if salt generation fails or
    /// [`Error::Cryptography`] if key derivation fails.
    pub fn encrypt_with_params(
        &self,
        passphrase: &Passphrase,
        params: Argon2Params,
    ) -> Result<String, Error> {
        let mut salt = [0; 16];
        getrandom::fill(&mut salt).map_err(|_| Error::Randomness)?;
        self.encrypt_with_salt(passphrase, params, &salt)
    }

    fn encrypt_with_salt(
        &self,
        passphrase: &Passphrase,
        params: Argon2Params,
        salt: &[u8; 16],
    ) -> Result<String, Error> {
        let count = self.0.kem_keys.len();
        let plain_len = STORED_MIN_PLAIN + count * KEM_RECORD_SIZE;
        let total_len = AD.end + plain_len + AesGcm::TAG_SIZE;
        let mut bytes = Zeroizing::new(vec![0u8; total_len]);
        params.write_to(&mut bytes[HEADER]);
        bytes[SALT].copy_from_slice(salt);
        let (kcm, cipher) = passphrase.derive_stored_key(params, &bytes[HEADER])?;
        bytes[KEY_COMMITMENT].copy_from_slice(&*kcm);
        let (ad, body) = bytes.split_at_mut(AD.end);
        let (plain, tag_bytes) = body.split_at_mut(plain_len);
        plain[..SLH_SECRET_KEY_SIZE].copy_from_slice(self.0.sk.as_bytes());
        plain[SLH_SECRET_KEY_SIZE] = count as u8;
        let mut off = STORED_MIN_PLAIN;
        for record in &self.0.kem_keys {
            plain[off..off + KEM_SEED_SIZE].copy_from_slice(&*record.seed);
            plain[off + KEM_SEED_SIZE..off + KEM_SEED_SIZE + 8]
                .copy_from_slice(&record.not_before.to_be_bytes());
            plain[off + KEM_SEED_SIZE + 8..off + KEM_RECORD_SIZE]
                .copy_from_slice(&record.not_after.to_be_bytes());
            off += KEM_RECORD_SIZE;
        }
        let tag = cipher.encrypt_in_place(&[0; 12], ad, plain).unwrap();
        tag_bytes.copy_from_slice(&tag);
        Ok(URL_SAFE_NO_PAD.encode(&*bytes))
    }

    /// Validate a stored secret key set's framing and return its Argon2id
    /// settings without unlocking it.
    ///
    /// Checks canonical base64 encoding, length divisibility
    /// (`238 + 80·c` for `0 <= c <= 255`), format version, and parameter bounds.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if the encoding, length, version, or
    /// Argon2id parameters are invalid.
    pub fn encrypted_params(encoded: &[u8]) -> Result<Argon2Params, Error> {
        let bytes = decode_stored_bytes(encoded)?;
        Argon2Params::read_from(&bytes[HEADER])
    }

    /// Unlock a stored secret key set with its passphrase (§4.3).
    ///
    /// Checks canonical base64, length divisibility, version, and Argon2id
    /// bounds before running Argon2id, compares `kcm` in constant time, verifies
    /// GCM authentication, and validates all KEM record windows and distinct
    /// `d_j` seeds. Does not expand ML-KEM seeds or recompute `PK.root`.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] for malformed input or failed
    /// authentication, including an incorrect passphrase, and
    /// [`Error::Cryptography`] if key derivation fails.
    pub fn decrypt(encoded: &[u8], passphrase: &Passphrase) -> Result<Self, Error> {
        let bytes = decode_stored_bytes(encoded)?;
        let params = Argon2Params::read_from(&bytes[HEADER])?;
        let (kcm, cipher) = passphrase.derive_stored_key(params, &bytes[HEADER])?;
        if !bool::from(kcm.ct_eq(&bytes[KEY_COMMITMENT])) {
            return Err(Error::InvalidKey);
        }
        let plain_len = bytes.len() - AD.end - AesGcm::TAG_SIZE;
        let mut plain = Zeroizing::new(bytes[AD.end..AD.end + plain_len].to_vec());
        let tag: &[u8; AesGcm::TAG_SIZE] = bytes[AD.end + plain_len..].try_into().unwrap();
        cipher
            .decrypt_in_place(&[0; 12], &bytes[AD], &mut plain, tag)
            .map_err(|_| Error::InvalidKey)?;
        let count = usize::from(plain[SLH_SECRET_KEY_SIZE]);
        if plain.len() != STORED_MIN_PLAIN + count * KEM_RECORD_SIZE {
            return Err(Error::InvalidKey);
        }
        let sk_bytes: &[u8; SLH_SECRET_KEY_SIZE] = plain[..SLH_SECRET_KEY_SIZE].try_into().unwrap();
        let sk = SigningKey256s::from_bytes(sk_bytes);

        let mut kem_keys = Vec::with_capacity(count);
        let mut seen_d: HashSet<[u8; 32]> = HashSet::with_capacity(count);
        for chunk in plain[STORED_MIN_PLAIN..].as_chunks::<KEM_RECORD_SIZE>().0 {
            let seed: [u8; KEM_SEED_SIZE] = chunk[..KEM_SEED_SIZE].try_into().unwrap();
            let d: [u8; 32] = seed[..32].try_into().unwrap();
            if !seen_d.insert(d) {
                return Err(Error::InvalidKey);
            }
            let not_before =
                u64::from_be_bytes(chunk[KEM_SEED_SIZE..KEM_SEED_SIZE + 8].try_into().unwrap());
            let not_after = u64::from_be_bytes(chunk[KEM_SEED_SIZE + 8..].try_into().unwrap());
            if not_before >= not_after {
                return Err(Error::InvalidKey);
            }
            kem_keys.push(SecretKemKey::new(
                Zeroizing::new(seed),
                not_before,
                not_after,
            ));
        }

        Ok(Self::from_signing_key(sk, kem_keys))
    }
}

/// A passphrase for protecting and unlocking a stored [`SecretKey`].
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

    fn derive_stored_key(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::{KEYS, REJECT};

    #[test]
    fn passphrase_raw_utf8() {
        let nfc = Passphrase::new("café").unwrap();
        let nfd = Passphrase::new("cafe\u{301}").unwrap();
        assert!(nfc != nfd);

        let unchanged = " A\u{a0}ﬁ\u{378}\nline2 ";
        assert_eq!(Passphrase::new(unchanged).unwrap().0.as_str(), unchanged);
    }

    #[test]
    fn passphrase_length_limits() {
        assert!(matches!(Passphrase::new(""), Err(Error::InvalidPassphrase)));
        assert!(Passphrase::new("a").is_ok());
        assert!(Passphrase::new(&"a".repeat(MAX_PASSPHRASE_LEN)).is_ok());
        assert!(matches!(
            Passphrase::new(&"a".repeat(MAX_PASSPHRASE_LEN + 1)),
            Err(Error::InvalidPassphrase)
        ));
    }

    #[test]
    fn key_vectors() {
        let mut key = SecretKey::from_slh_seed(&KEYS.bytes("slh_seed"));
        assert_eq!(key.0.sk.as_bytes(), &KEYS.bytes::<128>("sk"));
        assert_eq!(key.identity().as_bytes(), &KEYS.bytes::<64>("vk"));
        assert_eq!(
            SecretKey::from_raw_slh_key(&KEYS.bytes("sk"))
                .unwrap()
                .identity(),
            key.identity()
        );

        let mut bad_sk = KEYS.bytes::<128>("sk");
        bad_sk[127] ^= 1;
        assert!(matches!(
            SecretKey::from_raw_slh_key(&bad_sk),
            Err(Error::InvalidKey)
        ));

        let pw = Passphrase::new(KEYS.field("passphrase")).unwrap();
        let salt = KEYS.bytes("salt");

        // Signing-only (c = 0) vectors.
        let pub_so = key
            .build_public_key_set(Some(&KEYS.bytes("pub_signing_only_rnd")))
            .unwrap();
        assert_eq!(pub_so.encode(), KEYS.field("public_signing_only"));
        let decoded_so =
            PublicKeySet::decode(KEYS.field("public_signing_only").as_bytes()).unwrap();
        assert_eq!(decoded_so, pub_so);
        assert!(decoded_so.kem_keys().is_empty());
        assert_eq!(
            key.encrypt_with_salt(&pw, Argon2Params::default(), &salt)
                .unwrap(),
            KEYS.field("stored_signing_only")
        );

        // Two KEM keys stored in reverse ek order inside .key, sorted ascending in .pub.
        let ek_0 = KEYS.bytes::<1568>("ek_0");
        let ek_1 = KEYS.bytes::<1568>("ek_1");
        let nb0 = KEYS.u64("not_before_0");
        let na0 = KEYS.u64("not_after_0");
        let nb1 = KEYS.u64("not_before_1");
        let na1 = KEYS.u64("not_after_1");
        let (first, second) = if ek_0 < ek_1 {
            (
                (
                    KEYS.bytes("kem_seed_1"),
                    nb1,
                    na1,
                    KEYS.bytes::<64>("pkh_kem_1"),
                ),
                (
                    KEYS.bytes("kem_seed_0"),
                    nb0,
                    na0,
                    KEYS.bytes::<64>("pkh_kem_0"),
                ),
            )
        } else {
            (
                (
                    KEYS.bytes("kem_seed_0"),
                    nb0,
                    na0,
                    KEYS.bytes::<64>("pkh_kem_0"),
                ),
                (
                    KEYS.bytes("kem_seed_1"),
                    nb1,
                    na1,
                    KEYS.bytes::<64>("pkh_kem_1"),
                ),
            )
        };
        let k_a = key.add_kem_seed(&first.0, first.1, first.2).unwrap();
        assert_eq!(k_a.kem_key_hash(), &first.3);
        let k_b = key.add_kem_seed(&second.0, second.1, second.2).unwrap();
        assert_eq!(k_b.kem_key_hash(), &second.3);

        let pub_set = key
            .build_public_key_set(Some(&KEYS.bytes("pub_rnd")))
            .unwrap();
        assert_eq!(pub_set.encode(), KEYS.field("public"));
        let decoded = PublicKeySet::decode(KEYS.field("public").as_bytes()).unwrap();
        assert_eq!(decoded, pub_set);
        assert_eq!(decoded.kem_keys().len(), 2);
        assert!(
            decoded.kem_keys()[0].recipient.ek().as_bytes()
                < decoded.kem_keys()[1].recipient.ek().as_bytes()
        );
        assert_eq!(decoded.active_recipients(nb0).len(), 1);
        assert_eq!(decoded.active_recipients(nb1).len(), 2);
        assert_eq!(decoded.active_recipients(na0).len(), 1);
        assert_eq!(decoded.active_recipients(na1).len(), 0);

        for (field, params) in [
            ("stored", Argon2Params::default()),
            ("stored_custom", Argon2Params::new(81921, 2, 3).unwrap()),
        ] {
            let stored = key.encrypt_with_salt(&pw, params, &salt).unwrap();
            assert_eq!(stored, KEYS.field(field));
            assert_eq!(
                SecretKey::encrypted_params(stored.as_bytes()).unwrap(),
                params
            );
            let restored = SecretKey::decrypt(stored.as_bytes(), &pw).unwrap();
            assert_eq!(restored.identity(), key.identity());
            assert_eq!(restored.kem_key_count(), 2);
            let re_pub = restored
                .build_public_key_set(Some(&KEYS.bytes("pub_rnd")))
                .unwrap();
            assert_eq!(re_pub, pub_set);
        }

        // Context separation rejections on .pub.
        for field in ["pub_detached_ctx", "pub_header_ctx"] {
            assert!(matches!(
                PublicKeySet::decode(REJECT.field(field).as_bytes()),
                Err(Error::InvalidKey)
            ));
        }
    }

    #[test]
    fn argon2_cost_bounds_and_stored_key_lengths() {
        for (m, t, p) in [(32_768, 2, 1), (524_288, 8, 16)] {
            let params = Argon2Params::new(m, t, p).unwrap();
            assert_eq!(
                (params.memory_kib(), params.iterations(), params.lanes()),
                (m, t, p)
            );
        }
        let pw = Passphrase::new("sample").unwrap();
        for (m, t, p) in [
            (32_767, 2, 1),
            (524_289, 2, 1),
            (32_768, 1, 1),
            (32_768, 9, 1),
            (32_768, 2, 0),
            (32_768, 2, 17),
            (u32::MAX, u32::MAX, u32::MAX),
        ] {
            assert!(matches!(
                Argon2Params::new(m, t, p),
                Err(Error::InvalidArgon2Params)
            ));
            let mut bytes = [0u8; STORED_MIN_SIZE];
            bytes[VERSION] = STORED_KEY_VERSION;
            bytes[MEMORY_KIB].copy_from_slice(&m.to_be_bytes());
            bytes[ITERATIONS].copy_from_slice(&t.to_be_bytes());
            bytes[LANES].copy_from_slice(&p.to_be_bytes());
            let encoded = URL_SAFE_NO_PAD.encode(bytes);
            assert!(matches!(
                SecretKey::decrypt(encoded.as_bytes(), &pw),
                Err(Error::InvalidKey)
            ));
        }

        // Lengths not matching 238 + 80*c must reject before Argon2id.
        for bad_len in [
            STORED_MIN_SIZE - 1,
            STORED_MIN_SIZE + 1,
            STORED_MIN_SIZE + 79,
            STORED_MAX_SIZE + 80,
        ] {
            let mut bytes = vec![0u8; bad_len];
            Argon2Params::default().write_to(&mut bytes[HEADER]);
            let encoded = URL_SAFE_NO_PAD.encode(&bytes);
            assert!(matches!(
                SecretKey::encrypted_params(encoded.as_bytes()),
                Err(Error::InvalidKey)
            ));
            assert!(matches!(
                SecretKey::decrypt(encoded.as_bytes(), &pw),
                Err(Error::InvalidKey)
            ));
        }
    }

    #[test]
    fn public_key_set_rejects_unsorted_duplicate_and_invalid_windows() {
        let mut raw = URL_SAFE_NO_PAD.decode(KEYS.field("public")).unwrap();
        let sk = SecretKey::from_slh_seed(&KEYS.bytes("slh_seed"));
        let body_len = raw.len() - SLH_SIGNATURE_SIZE;

        // Swap the two sorted entries and re-sign -> unsorted must be rejected.
        let mut unsorted = raw[..body_len].to_vec();
        let (first, second) = unsorted[66..].split_at_mut(PUB_ENTRY_SIZE);
        first.swap_with_slice(second);
        let sig = sk.sign_bytes_with_rnd(&unsorted, PUB_SIG_CTX, &[7; 32]);
        unsorted.extend_from_slice(&sig);
        assert!(matches!(
            PublicKeySet::decode(URL_SAFE_NO_PAD.encode(&unsorted).as_bytes()),
            Err(Error::InvalidKey)
        ));

        // Duplicate entry -> rejected.
        let mut dup = raw[..body_len].to_vec();
        let entry0 = dup[66..66 + PUB_ENTRY_SIZE].to_vec();
        dup[66 + PUB_ENTRY_SIZE..].copy_from_slice(&entry0);
        let sig = sk.sign_bytes_with_rnd(&dup, PUB_SIG_CTX, &[8; 32]);
        dup.extend_from_slice(&sig);
        assert!(matches!(
            PublicKeySet::decode(URL_SAFE_NO_PAD.encode(&dup).as_bytes()),
            Err(Error::InvalidKey)
        ));

        // Equal not_before == not_after -> rejected.
        let mut bad_win = raw[..body_len].to_vec();
        let nb =
            bad_win[66 + EncapsulationKey1024::SIZE..66 + EncapsulationKey1024::SIZE + 8].to_vec();
        bad_win[66 + EncapsulationKey1024::SIZE + 8..66 + PUB_ENTRY_SIZE].copy_from_slice(&nb);
        let sig = sk.sign_bytes_with_rnd(&bad_win, PUB_SIG_CTX, &[9; 32]);
        bad_win.extend_from_slice(&sig);
        assert!(matches!(
            PublicKeySet::decode(URL_SAFE_NO_PAD.encode(&bad_win).as_bytes()),
            Err(Error::InvalidKey)
        ));

        // Flip signature byte -> rejected.
        raw[body_len] ^= 1;
        assert!(matches!(
            PublicKeySet::decode(URL_SAFE_NO_PAD.encode(&raw).as_bytes()),
            Err(Error::InvalidKey)
        ));
    }

    #[test]
    fn kem_management_and_duplicate_d_rejection() {
        let mut key = SecretKey::from_slh_seed(&KEYS.bytes("slh_seed"));
        let seed_a = [1u8; 64];
        let mut seed_same_d = [1u8; 64];
        seed_same_d[32] ^= 1;
        let k1 = key.add_kem_seed(&seed_a, 100, 200).unwrap();
        assert!(matches!(
            key.add_kem_seed(&seed_same_d, 100, 200),
            Err(Error::InvalidKey)
        ));
        assert!(matches!(
            key.add_kem_seed(&[2u8; 64], 200, 200),
            Err(Error::InvalidKey)
        ));
        assert!(matches!(
            key.add_kem_seed(&[2u8; 64], 201, 200),
            Err(Error::InvalidKey)
        ));
        let k2 = key.add_kem_seed(&[2u8; 64], 150, 300).unwrap();
        assert_eq!(key.kem_key_count(), 2);
        assert_eq!(key.prune_expired(199), 0);
        assert_eq!(key.prune_expired(200), 1);
        assert_eq!(key.kem_key_count(), 1);
        assert!(!key.remove_kem_key(k1.kem_key_hash()).unwrap());
        assert!(key.remove_kem_key(k2.kem_key_hash()).unwrap());
        assert_eq!(key.kem_key_count(), 0);
    }

    #[test]
    fn canonical_encodings() {
        fn check<T>(
            text: &str,
            min_raw: usize,
            max_raw: usize,
            parse: impl Fn(&[u8]) -> Result<T, Error>,
        ) {
            let decoded = decode_base64_variable(text.as_bytes(), min_raw, max_raw).unwrap();
            assert_eq!(
                decode_base64_variable(format!("{text}\n").as_bytes(), min_raw, max_raw).unwrap(),
                decoded
            );
            assert!(parse(format!("{text}\n").as_bytes()).is_ok());
            for suffix in ["=", " ", "\r\n", "\n\n"] {
                assert!(
                    decode_base64_variable(format!("{text}{suffix}").as_bytes(), min_raw, max_raw)
                        .is_err()
                );
                assert!(parse(format!("{text}{suffix}").as_bytes()).is_err());
            }
            assert!(parse(format!("{text}A").as_bytes()).is_err());
            if decoded.len().is_multiple_of(3) {
                return;
            }
            let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut alias = text.as_bytes().to_vec();
            let last = alias.last_mut().unwrap();
            let i = alphabet.iter().position(|x| x == last).unwrap();
            *last = alphabet[i ^ 1];
            assert!(decode_base64_variable(&alias, min_raw, max_raw).is_err());
            assert!(parse(&alias).is_err());
        }
        check(
            KEYS.field("public"),
            PUB_MIN_SIZE,
            PUB_MAX_SIZE,
            PublicKeySet::decode,
        );
        check(
            KEYS.field("public_signing_only"),
            PUB_MIN_SIZE,
            PUB_MAX_SIZE,
            PublicKeySet::decode,
        );
        check(
            KEYS.field("stored"),
            STORED_MIN_SIZE,
            STORED_MAX_SIZE,
            decode_stored_bytes,
        );
        check(
            KEYS.field("stored_signing_only"),
            STORED_MIN_SIZE,
            STORED_MAX_SIZE,
            decode_stored_bytes,
        );
    }

    #[test]
    fn stored_key_rejection() {
        let pw = Passphrase::new(KEYS.field("passphrase")).unwrap();
        let wrong = Passphrase::new("different").unwrap();
        let stored = KEYS.field("stored").as_bytes();
        assert!(matches!(
            SecretKey::decrypt(stored, &wrong),
            Err(Error::InvalidKey)
        ));
        let bytes = decode_stored_bytes(stored).unwrap();
        for index in [
            VERSION,
            MEMORY_KIB.end - 1,
            ITERATIONS.end - 1,
            LANES.end - 1,
            SALT.start,
            KEY_COMMITMENT.start,
            KEY_COMMITMENT.end - 1,
            AD.end,
            bytes.len() - 1,
        ] {
            let mut mutated = bytes.clone();
            mutated[index] ^= 1;
            let encoded = URL_SAFE_NO_PAD.encode(mutated);
            assert!(matches!(
                SecretKey::decrypt(encoded.as_bytes(), &pw),
                Err(Error::InvalidKey)
            ));
        }
        assert!(Passphrase::new("\u{feff}sample").is_err());
    }
}
