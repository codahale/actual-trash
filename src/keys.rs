//! Key generation, public-key text encoding, and passphrase-protected key storage (§§4.1–4.3).
use std::{
    fmt,
    ops::{Range, RangeInclusive},
    str::FromStr,
    sync::Arc,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use verified_garbage::{
    aead::aes_gcm::AesGcm,
    error::PasswordHashError,
    hashes::sha512::Sha512,
    kdf::{argon2, hkdf::Hkdf},
    mldsa87::{SigningKey87, VerifyingKey87},
    mlkem1024::{DecapsulationKey1024, EncapsulationKey1024},
};
use zeroize::Zeroizing;

use crate::{Error, MAX_PASSPHRASE_LEN};

const PUBLIC_KEY_SIZE: usize = EncapsulationKey1024::SIZE + VerifyingKey87::SIZE;
const SEED_SIZE: usize = 64;
const STORED_KEY_VERSION: u8 = 1;

const VERSION: usize = 0;
const MEMORY_KIB: Range<usize> = 1..5;
const ITERATIONS: Range<usize> = MEMORY_KIB.end..MEMORY_KIB.end + 4;
const LANES: Range<usize> = ITERATIONS.end..ITERATIONS.end + 4;
const SALT: Range<usize> = LANES.end..LANES.end + 16;
const HEADER: Range<usize> = 0..SALT.end;
const KEY_COMMITMENT: Range<usize> = HEADER.end..HEADER.end + 64;
const AD: Range<usize> = 0..KEY_COMMITMENT.end;
const ENCRYPTED_SEED: Range<usize> = KEY_COMMITMENT.end..KEY_COMMITMENT.end + SEED_SIZE;
const SEED_TAG: Range<usize> = ENCRYPTED_SEED.end..ENCRYPTED_SEED.end + AesGcm::TAG_SIZE;
const STORED_KEY_SIZE: usize = SEED_TAG.end;

const _: () = assert!(HEADER.end == 29);
const _: () = assert!(STORED_KEY_SIZE == 173);

const STORED_KEY_LABEL: &[u8] = b"actual-trash kdf:stored-key";

pub(crate) fn hkdf_expand<const N: usize>(hkdf: &Hkdf<Sha512>, info: &[u8]) -> Zeroizing<[u8; N]> {
    const { assert!(N <= 255 * Sha512::OUTPUT_SIZE) };
    let mut material = Zeroizing::new([0; N]);
    hkdf.expand(info, &mut *material).unwrap();
    material
}

fn decode<const N: usize>(encoded: &[u8]) -> Result<[u8; N], Error> {
    let encoded = encoded.strip_suffix(b"\n").unwrap_or(encoded);
    if encoded.len() != base64::encoded_len(N, false).unwrap() {
        return Err(Error::InvalidKey);
    }
    let mut bytes = [0; N];
    if URL_SAFE_NO_PAD.decode_slice(encoded, &mut bytes) != Ok(N) {
        return Err(Error::InvalidKey);
    }
    Ok(bytes)
}

/// A public key for encrypting files to someone and verifying their signatures.
///
/// Confirm the entire encoded key with its owner over a trusted channel.
/// It contains both an ML-KEM encapsulation key and an ML-DSA verification
/// key. Decoding a key tells you nothing about who owns it.
///
/// Clones share the key data and cached hash. [`Display`](fmt::Display)
/// produces the same text as [`Self::encode`]. [`FromStr`] accepts the same
/// input as [`Self::decode`].
#[derive(Clone)]
pub struct PublicKey(Arc<PublicKeyInner>);

struct PublicKeyInner {
    ek: EncapsulationKey1024,
    vk: VerifyingKey87,
    hash: [u8; 64],
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
            || (self.0.hash == other.0.hash && self.ek() == other.ek() && self.vk() == other.vk())
    }
}

impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey(")?;
        for byte in &self.hash()[..8] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("…)")
    }
}

impl FromStr for PublicKey {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        Self::decode(text.as_bytes())
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

impl std::hash::Hash for PublicKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        // The cached digest covers exactly the two components used by Eq.
        state.write(self.hash());
    }
}

impl PublicKey {
    /// Length in bytes of the encoded public key, excluding the optional LF.
    pub const ENCODED_LEN: usize = base64::encoded_len(PUBLIC_KEY_SIZE, false).unwrap();

    pub(crate) fn from_parts(ek: EncapsulationKey1024, vk: VerifyingKey87) -> Self {
        let mut h = Sha512::default();
        h.update(b"actual-trash hash:public-key");
        h.update(ek.as_bytes());
        h.update(vk.as_bytes());
        Self(Arc::new(PublicKeyInner {
            ek,
            vk,
            hash: h.finalize(),
        }))
    }

    /// Read a public key from the bytes produced by [`Self::encode`].
    ///
    /// A single trailing newline (`\n`) is optional. Other whitespace,
    /// including `\r\n`, is invalid.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if the encoding is noncanonical or the
    /// encapsulation key is invalid.
    pub fn decode(encoded: &[u8]) -> Result<Self, Error> {
        let bytes = decode::<PUBLIC_KEY_SIZE>(encoded)?;
        let (ek, vk) = bytes
            .split_first_chunk::<{ EncapsulationKey1024::SIZE }>()
            .unwrap();
        let ek = EncapsulationKey1024::from_bytes(ek).map_err(|_| Error::InvalidKey)?;
        let vk = VerifyingKey87::from_bytes(vk.try_into().unwrap());
        Ok(Self::from_parts(ek, vk))
    }

    /// Return the complete public key as unpadded URL-safe base64 without
    /// a trailing newline.
    pub fn encode(&self) -> String {
        let mut bytes = [0; PUBLIC_KEY_SIZE];
        bytes[..EncapsulationKey1024::SIZE].copy_from_slice(self.ek().as_bytes());
        bytes[EncapsulationKey1024::SIZE..].copy_from_slice(self.vk().as_bytes());
        URL_SAFE_NO_PAD.encode(bytes)
    }

    pub(crate) fn ek(&self) -> &EncapsulationKey1024 {
        &self.0.ek
    }

    pub(crate) fn vk(&self) -> &VerifyingKey87 {
        &self.0.vk
    }

    pub(crate) fn hash(&self) -> &[u8; 64] {
        &self.0.hash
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
/// let key = SecretKey::generate()?;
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

/// A secret key for signing files and decrypting messages sent to you.
///
/// Create one with [`Self::generate`] and share its [`public key`](Self::public_key)
/// (also accessible via [`AsRef<PublicKey>`]). Use [`Self::encrypt`] to protect
/// it with a passphrase for storage. A single 64-byte seed determines both the
/// signing and decryption keys.
///
/// The seed is zeroized on drop, and [`Debug`](fmt::Debug) output is redacted.
pub struct SecretKey(Box<SecretKeyInner>);

struct SecretKeyInner {
    seed: Zeroizing<[u8; SEED_SIZE]>,
    dk: DecapsulationKey1024,
    sk: SigningKey87,
    public: PublicKey,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey { .. }")
    }
}

impl AsRef<PublicKey> for SecretKey {
    fn as_ref(&self) -> &PublicKey {
        &self.0.public
    }
}

impl SecretKey {
    /// Length in bytes of the encrypted key encoding, excluding the optional LF.
    pub const ENCRYPTED_LEN: usize = base64::encoded_len(STORED_KEY_SIZE, false).unwrap();

    /// Generate a new key from operating system randomness.
    ///
    /// # Errors
    /// Returns [`Error::Randomness`] if the seed cannot be generated or
    /// [`Error::Cryptography`] if key derivation fails.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0; SEED_SIZE]);
        getrandom::fill(&mut *seed).map_err(|_| Error::Randomness)?;
        Self::expand(seed)
    }

    /// Derive the same signing and decryption keys from the same 64-byte seed.
    ///
    /// Use a uniformly random seed and keep it private. Anyone with the
    /// seed can recreate the key without a passphrase. To create a new key
    /// using operating system randomness, use [`Self::generate`].
    ///
    /// # Errors
    /// Returns [`Error::Cryptography`] if key derivation fails.
    pub fn from_seed(seed: &[u8; SEED_SIZE]) -> Result<Self, Error> {
        Self::expand(Zeroizing::new(*seed))
    }

    fn expand(seed: Zeroizing<[u8; SEED_SIZE]>) -> Result<Self, Error> {
        let hkdf = Hkdf::<Sha512>::new(None, &*seed);
        let kem = hkdf_expand(&hkdf, b"actual-trash kdf:ml-kem-1024");
        let dsa = hkdf_expand(&hkdf, b"actual-trash kdf:ml-dsa-87");
        let dk = DecapsulationKey1024::from_seed(&kem).map_err(|_| Error::Cryptography)?;
        let sk = SigningKey87::from_seed(&dsa).map_err(|_| Error::Cryptography)?;
        let public =
            PublicKey::from_parts(dk.encapsulation_key().clone(), sk.verifying_key().clone());
        Ok(Self(Box::new(SecretKeyInner {
            seed,
            dk,
            sk,
            public,
        })))
    }

    /// Return the public key for encryption and verification.
    pub fn public_key(&self) -> PublicKey {
        self.0.public.clone()
    }

    pub(crate) fn dk(&self) -> &DecapsulationKey1024 {
        &self.0.dk
    }

    pub(crate) fn sk(&self) -> &SigningKey87 {
        &self.0.sk
    }

    /// Return a passphrase-protected copy of this secret key as text.
    ///
    /// Save the returned string and use [`Self::decrypt`] to unlock it.
    /// Each call uses the default [`Argon2Params`] and a fresh salt, so
    /// saving the same key twice produces different encodings.
    ///
    /// # Errors
    /// Returns [`Error::Randomness`] if salt generation fails or
    /// [`Error::Cryptography`] if key derivation fails.
    pub fn encrypt(&self, passphrase: &Passphrase) -> Result<String, Error> {
        self.encrypt_with_params(passphrase, Argon2Params::default())
    }

    /// Protect this secret key with a passphrase and custom Argon2id settings.
    ///
    /// As with [`Self::encrypt`], the returned text includes a fresh salt
    /// and the settings [`Self::decrypt`] needs to unlock the key.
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
        let mut bytes = Zeroizing::new([0; STORED_KEY_SIZE]);
        params.write_to(&mut bytes[HEADER]);
        bytes[SALT].copy_from_slice(salt);
        let (kcm, cipher) = passphrase.derive_stored_key(params, &bytes[HEADER])?;
        bytes[KEY_COMMITMENT].copy_from_slice(&*kcm);
        let (ad, body) = bytes.split_at_mut(AD.end);
        let (seed, tag_bytes) = body.split_at_mut(SEED_SIZE);
        seed.copy_from_slice(&*self.0.seed);
        let tag = cipher.encrypt_in_place(&[0; 12], ad, seed).unwrap();
        tag_bytes.copy_from_slice(&tag);
        Ok(URL_SAFE_NO_PAD.encode(&bytes[..]))
    }

    /// Validate a stored secret key's framing and return its Argon2id settings
    /// without unlocking it.
    ///
    /// Checks canonical base64 encoding, length, format version, and parameter
    /// bounds. This does not verify the passphrase, key commitment, or seed.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if the encoding, version, or Argon2id
    /// parameters are invalid.
    pub fn encrypted_params(encoded: &[u8]) -> Result<Argon2Params, Error> {
        let bytes = decode::<STORED_KEY_SIZE>(encoded)?;
        Argon2Params::read_from(&bytes[HEADER])
    }

    /// Unlock a stored secret key with its passphrase.
    ///
    /// Pass the bytes returned by [`Self::encrypt`] or [`Self::encrypt_with_params`],
    /// optionally followed by a single `\n`. This function checks the version
    /// byte and stored settings before running Argon2id, compares the key
    /// commitment in constant time, and verifies the encrypted seed before
    /// deriving either private key.
    ///
    /// Even an invalid key file can request up to 512 MiB of memory and 8
    /// passes. Call [`Self::encrypted_params`] first if you want to enforce
    /// stricter cost limits before running Argon2id.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] for malformed input or failed authentication,
    /// including an incorrect passphrase, and [`Error::Cryptography`] if key
    /// derivation fails.
    pub fn decrypt(encoded: &[u8], passphrase: &Passphrase) -> Result<Self, Error> {
        let bytes = decode::<STORED_KEY_SIZE>(encoded)?;
        let params = Argon2Params::read_from(&bytes[HEADER])?;
        let (kcm, cipher) = passphrase.derive_stored_key(params, &bytes[HEADER])?;
        if !bool::from(kcm.ct_eq(&bytes[KEY_COMMITMENT])) {
            return Err(Error::InvalidKey);
        }
        let mut seed = Zeroizing::new([0; SEED_SIZE]);
        seed.copy_from_slice(&bytes[ENCRYPTED_SEED]);
        let tag = bytes[SEED_TAG].try_into().unwrap();
        cipher
            .decrypt_in_place(&[0; 12], &bytes[AD], &mut *seed, tag)
            .map_err(|_| Error::InvalidKey)?;
        Self::expand(seed)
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
    /// Because no normalization is performed, canonically equivalent forms
    /// such as NFC `"café"` and NFD `"cafe\u{301}"` derive different keys.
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
    use crate::vectors::KEYS;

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
    fn key_vector() {
        let key = SecretKey::from_seed(&KEYS.bytes("seed")).unwrap();
        let encoded = key.public_key().encode();
        assert_eq!(encoded, KEYS.field("public"));
        let bytes = URL_SAFE_NO_PAD.decode(&encoded).unwrap();
        assert_eq!(bytes, KEYS.bytes::<PUBLIC_KEY_SIZE>("pk"));
        let pk = PublicKey::decode(KEYS.field("public").as_bytes()).unwrap();
        assert_eq!(key.public_key(), pk);
        assert_eq!(key.as_ref(), &pk);
        assert_eq!(pk.encode(), KEYS.field("public"));
        let pw = Passphrase::new(KEYS.field("passphrase")).unwrap();
        for (field, params) in [
            ("stored", Argon2Params::default()),
            ("stored_custom", Argon2Params::new(81921, 2, 3).unwrap()),
        ] {
            let stored = key
                .encrypt_with_salt(&pw, params, &KEYS.bytes("salt"))
                .unwrap();
            assert_eq!(stored, KEYS.field(field));
            let restored = SecretKey::decrypt(stored.as_bytes(), &pw).unwrap();
            assert_eq!(*restored.0.seed, *key.0.seed);
            assert_eq!(restored.public_key(), pk);
        }
    }

    #[test]
    fn argon2_cost_bounds() {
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
            let mut bytes = [0; STORED_KEY_SIZE];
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
    }

    #[test]
    fn identity_includes_both_components() {
        let pk = PublicKey::decode(KEYS.field("public").as_bytes()).unwrap();
        for i in [EncapsulationKey1024::SIZE - 1, EncapsulationKey1024::SIZE] {
            let mut bytes = KEYS.bytes::<PUBLIC_KEY_SIZE>("pk");
            bytes[i] ^= 1;
            let other = PublicKey::decode(URL_SAFE_NO_PAD.encode(bytes).as_bytes()).unwrap();
            assert_ne!(pk, other);
            assert_ne!(pk.hash(), other.hash());
        }
    }

    #[test]
    fn public_key_text_round_trip() {
        let encoded = KEYS.field("public");
        let key = encoded.parse::<PublicKey>().unwrap();
        assert_eq!(key.to_string(), encoded);
        assert_eq!(format!("{encoded}\n").parse::<PublicKey>().unwrap(), key);
        for suffix in [" ", "=", "\r\n", "\n\n"] {
            assert!(matches!(
                format!("{encoded}{suffix}").parse::<PublicKey>(),
                Err(Error::InvalidKey)
            ));
        }
    }

    #[test]
    fn public_key_hash_is_shared_across_clones_and_secret_keys() {
        let encoded = KEYS.field("public");
        let pk = PublicKey::decode(encoded.as_bytes()).unwrap();
        let key = SecretKey::from_seed(&KEYS.bytes("seed")).unwrap();
        let other = key.public_key();
        let hash = pk.hash();
        assert!(std::ptr::eq(hash, pk.hash()));
        assert!(std::ptr::eq(hash, pk.clone().hash()));
        assert_eq!(pk, other);
        assert_eq!(hash, other.hash());
        assert_eq!(pk.encode(), encoded);
        assert!(std::ptr::eq(key.as_ref().hash(), other.hash()));
        assert!(std::ptr::eq(key.as_ref().hash(), key.public_key().hash()));
    }

    #[test]
    fn encrypted_params_validates_header_without_passphrase() {
        assert_eq!(
            SecretKey::encrypted_params(KEYS.field("stored").as_bytes()).unwrap(),
            Argon2Params::default()
        );
        assert_eq!(
            SecretKey::encrypted_params(KEYS.field("stored_custom").as_bytes()).unwrap(),
            Argon2Params::new(81921, 2, 3).unwrap()
        );
        assert!(matches!(
            SecretKey::encrypted_params(KEYS.field("public").as_bytes()),
            Err(Error::InvalidKey)
        ));
    }

    #[test]
    fn canonical_encodings() {
        fn check<const N: usize>(text: &str) {
            let decoded = decode::<N>(text.as_bytes()).unwrap();
            assert_eq!(
                decode::<N>(format!("{text}\n").as_bytes()).unwrap(),
                decoded
            );
            for suffix in ["=", " ", "\r\n", "\n\n", "A"] {
                assert!(decode::<N>(format!("{text}{suffix}").as_bytes()).is_err());
            }
            assert!(decode::<N>(&text.as_bytes()[1..]).is_err());
            if N.is_multiple_of(3) {
                return;
            }
            // Flip only a discarded bit in the last base64 digit.
            let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut alias = text.as_bytes().to_vec();
            let last = alias.last_mut().unwrap();
            let i = alphabet.iter().position(|x| x == last).unwrap();
            *last = alphabet[i ^ 1];
            assert!(decode::<N>(&alias).is_err());
        }
        check::<PUBLIC_KEY_SIZE>(KEYS.field("public"));
        check::<STORED_KEY_SIZE>(KEYS.field("stored"));
    }

    #[test]
    fn invalid_kem_coefficient() {
        let mut bytes = decode::<PUBLIC_KEY_SIZE>(KEYS.field("public").as_bytes()).unwrap();
        bytes[..2].fill(0xff);
        assert!(PublicKey::decode(URL_SAFE_NO_PAD.encode(bytes).as_bytes()).is_err());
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
        let bytes = decode::<STORED_KEY_SIZE>(stored).unwrap();
        let without_argon2_params = URL_SAFE_NO_PAD.encode(&bytes[SALT.start..]);
        assert!(matches!(
            SecretKey::decrypt(without_argon2_params.as_bytes(), &pw),
            Err(Error::InvalidKey)
        ));
        for index in [
            VERSION,
            MEMORY_KIB.end - 1,
            ITERATIONS.end - 1,
            LANES.end - 1,
            SALT.start,
            KEY_COMMITMENT.start,
            KEY_COMMITMENT.end - 1,
            ENCRYPTED_SEED.start,
            SEED_TAG.start,
        ] {
            let mut bytes = decode::<STORED_KEY_SIZE>(stored).unwrap();
            bytes[index] ^= 1;
            let encoded = URL_SAFE_NO_PAD.encode(bytes);
            assert!(matches!(
                SecretKey::decrypt(encoded.as_bytes(), &pw),
                Err(Error::InvalidKey)
            ));
        }
        assert!(Passphrase::new("\u{feff}sample").is_err());
    }
}
