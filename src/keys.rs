use std::sync::OnceLock;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use unicode_normalization::UnicodeNormalization;
use verified_garbage::{
    aead::aes_gcm::AesGcm,
    hashes::sha512::Sha512,
    kdf::{argon2, hkdf::Hkdf},
    mldsa87::{SigningKey87, VerifyingKey87},
    mlkem1024::{DecapsulationKey1024, EncapsulationKey1024},
};
use zeroize::Zeroizing;

use crate::Error;

const PUBLIC_KEY_SIZE: usize = EncapsulationKey1024::SIZE + VerifyingKey87::SIZE;
const STORED_KEY_SIZE: usize = 16 + 32 + 16; // Salt, encrypted seed, tag.

fn decode<const N: usize>(encoded: &[u8]) -> Result<[u8; N], Error> {
    let encoded = encoded.strip_suffix(b"\n").unwrap_or(encoded);
    let mut bytes = [0; N];
    if URL_SAFE_NO_PAD.decode_slice(encoded, &mut bytes) != Ok(N) {
        return Err(Error::InvalidKey);
    }
    Ok(bytes)
}

fn hash_public_key(ek: &EncapsulationKey1024, vk: &VerifyingKey87) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(ek.as_bytes());
    h.update(vk.as_bytes());
    h.finalize()
}

/// A validated ML-KEM encapsulation key and ML-DSA verification key.
#[derive(Clone, Debug)]
pub struct PublicKey {
    ek: EncapsulationKey1024,
    vk: VerifyingKey87,
    hash: OnceLock<[u8; 64]>,
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.ek == other.ek && self.vk == other.vk
    }
}

impl Eq for PublicKey {}

impl PublicKey {
    /// Length in bytes of the encoded public key, excluding the optional LF.
    pub const ENCODED_LEN: usize = base64::encoded_len(PUBLIC_KEY_SIZE, false).unwrap();

    pub(crate) fn new(ek: EncapsulationKey1024, vk: VerifyingKey87) -> Self {
        Self {
            ek,
            vk,
            hash: OnceLock::new(),
        }
    }

    /// Decode a canonical key, optionally followed by a single LF.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] for a noncanonical encoding or invalid encapsulation key.
    pub fn decode(encoded: &[u8]) -> Result<Self, Error> {
        let bytes = decode::<PUBLIC_KEY_SIZE>(encoded)?;
        let (ek, vk) = bytes
            .split_first_chunk::<{ EncapsulationKey1024::SIZE }>()
            .unwrap();
        Ok(Self::new(
            EncapsulationKey1024::from_bytes(ek).map_err(|_| Error::InvalidKey)?,
            VerifyingKey87::from_bytes(vk.try_into().unwrap()),
        ))
    }

    /// Encode the key as unpadded URL-safe base64 without a trailing LF.
    pub fn encode(&self) -> String {
        let mut bytes = [0; PUBLIC_KEY_SIZE];
        let (ek, vk) = bytes.split_at_mut(EncapsulationKey1024::SIZE);
        ek.copy_from_slice(self.ek.as_bytes());
        vk.copy_from_slice(self.vk.as_bytes());
        URL_SAFE_NO_PAD.encode(bytes)
    }

    pub(crate) fn ek(&self) -> &EncapsulationKey1024 {
        &self.ek
    }

    pub(crate) fn vk(&self) -> &VerifyingKey87 {
        &self.vk
    }

    pub(crate) fn hash(&self) -> &[u8; 64] {
        self.hash
            .get_or_init(|| hash_public_key(&self.ek, &self.vk))
    }
}

/// A seed and the two private keys derived from it (§4.1).
pub struct SecretKey {
    seed: Zeroizing<[u8; 32]>,
    dk: DecapsulationKey1024,
    sk: SigningKey87,
    public_key_hash: OnceLock<[u8; 64]>,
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
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *seed).map_err(|_| Error::Randomness)?;
        Self::expand(seed)
    }

    /// Import a uniformly random 32-byte seed.
    ///
    /// # Errors
    /// Returns [`Error::Cryptography`] if key derivation fails.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, Error> {
        Self::expand(Zeroizing::new(*seed))
    }

    fn expand(seed: Zeroizing<[u8; 32]>) -> Result<Self, Error> {
        let hkdf = Hkdf::<Sha512>::new(None, &*seed);
        let mut kem = Zeroizing::new([0; 64]);
        let mut dsa = Zeroizing::new([0; 32]);
        hkdf.expand(b"actual-trash ml-kem-1024", &mut *kem).unwrap();
        hkdf.expand(b"actual-trash ml-dsa-87", &mut *dsa).unwrap();
        Ok(Self {
            seed,
            dk: DecapsulationKey1024::from_seed(&kem).map_err(|_| Error::Cryptography)?,
            sk: SigningKey87::from_seed(&dsa).map_err(|_| Error::Cryptography)?,
            public_key_hash: OnceLock::new(),
        })
    }

    /// Return the corresponding public key for encryption and verification.
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            ek: self.dk.encapsulation_key().clone(),
            vk: self.sk.verifying_key().clone(),
            hash: self.public_key_hash.clone(),
        }
    }

    pub(crate) fn dk(&self) -> &DecapsulationKey1024 {
        &self.dk
    }

    pub(crate) fn sk(&self) -> &SigningKey87 {
        &self.sk
    }

    pub(crate) fn public_key_hash(&self) -> &[u8; 64] {
        self.public_key_hash
            .get_or_init(|| hash_public_key(self.dk.encapsulation_key(), self.sk.verifying_key()))
    }

    /// Encrypt the seed in at-rest format 1, using a fresh salt.
    ///
    /// # Errors
    /// Returns [`Error::Randomness`] if salt generation fails or
    /// [`Error::Cryptography`] if key derivation or encryption fails.
    pub fn encrypt(&self, passphrase: &Passphrase) -> Result<String, Error> {
        let mut salt = [0; 16];
        getrandom::fill(&mut salt).map_err(|_| Error::Randomness)?;
        self.encrypt_with_salt(passphrase, &salt)
    }

    fn encrypt_with_salt(&self, passphrase: &Passphrase, salt: &[u8; 16]) -> Result<String, Error> {
        let cipher = passphrase.cipher(salt)?;
        let mut bytes = Zeroizing::new([0; STORED_KEY_SIZE]);
        bytes[..16].copy_from_slice(salt);
        bytes[16..48].copy_from_slice(&*self.seed);
        let tag = cipher
            .encrypt_in_place(&[0; 12], b"", &mut bytes[16..48])
            .map_err(|_| Error::Cryptography)?;
        bytes[48..].copy_from_slice(&tag);
        Ok(URL_SAFE_NO_PAD.encode(&bytes[..]))
    }

    /// Authenticate the stored seed before deriving either private key.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] for malformed input or failed authentication,
    /// including an incorrect passphrase, and [`Error::Cryptography`] for derivation failures.
    pub fn decrypt(encoded: &[u8], passphrase: &Passphrase) -> Result<Self, Error> {
        let bytes = decode::<STORED_KEY_SIZE>(encoded)?;
        let cipher = passphrase.cipher(bytes[..16].try_into().unwrap())?;
        let mut seed = Zeroizing::new([0; 32]);
        seed.copy_from_slice(&bytes[16..48]);
        cipher
            .decrypt_in_place(&[0; 12], b"", &mut *seed, bytes[48..].try_into().unwrap())
            .map_err(|_| Error::InvalidKey)?;
        Self::expand(seed)
    }
}

const _: () = assert!(matches!(unicode_normalization::UNICODE_VERSION, (18, 0, 0)));

/// A passphrase normalized to Unicode 18.0.0 NFC for at-rest format 1.
#[derive(PartialEq, Eq)]
pub struct Passphrase(Zeroizing<String>);

impl Passphrase {
    /// Normalize the supplied text without trimming whitespace.
    ///
    /// # Errors
    /// Returns [`Error::InvalidPassphrase`] for empty text or an initial byte-order mark.
    pub fn new(text: &str) -> Result<Self, Error> {
        if text.is_empty() || text.starts_with('\u{feff}') {
            return Err(Error::InvalidPassphrase);
        }
        Ok(Self(Zeroizing::new(text.nfc().collect())))
    }

    fn cipher(&self, salt: &[u8; 16]) -> Result<AesGcm, Error> {
        let params = argon2::Params {
            variant: argon2::Variant::Argon2id,
            iterations: 3,
            memory_kib: 65536,
            lanes: 4,
        };
        let mut key = Zeroizing::new([0; 32]);
        argon2::derive(
            &params,
            self.0.as_bytes(),
            salt,
            64 * 1024 * 1024,
            &mut *key,
        )
        .map_err(|_| Error::Cryptography)?;
        Ok(AesGcm::new(&*key).unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::KEYS;

    #[test]
    fn passphrase_nfc() {
        let pw = Passphrase::new("cafe\u{301}").unwrap();
        assert_eq!(pw.0.as_str(), "café");
        assert!(pw == Passphrase::new("café").unwrap());

        let unchanged = " A\u{a0}ﬁ\u{378} ";
        assert_eq!(Passphrase::new(unchanged).unwrap().0.as_str(), unchanged);
    }

    #[test]
    fn key_vector() {
        let key = SecretKey::from_seed(&KEYS.bytes("seed")).unwrap();
        let pk = PublicKey::decode(KEYS.field("public").as_bytes()).unwrap();
        assert_eq!(key.public_key(), pk);
        assert_eq!(pk.encode(), KEYS.field("public"));
        let pw = Passphrase::new(KEYS.field("passphrase")).unwrap();
        let stored = key.encrypt_with_salt(&pw, &KEYS.bytes("salt")).unwrap();
        assert_eq!(stored, KEYS.field("stored"));
        let restored = SecretKey::decrypt(stored.as_bytes(), &pw).unwrap();
        assert_eq!(*restored.seed, *key.seed);
        assert_eq!(restored.public_key(), pk);
    }

    #[test]
    fn public_key_hash_is_lazy_and_independent_of_equality() {
        let encoded = KEYS.field("public");
        let pk = PublicKey::decode(encoded.as_bytes()).unwrap();
        let other = SecretKey::from_seed(&KEYS.bytes("seed"))
            .unwrap()
            .public_key();
        assert!(pk.hash.get().is_none());
        let hash = pk.hash();
        assert!(std::ptr::eq(hash, pk.hash()));
        assert_eq!(pk, other);
        assert!(other.hash.get().is_none());
        assert_eq!(pk.encode(), encoded);
        assert_eq!(pk.clone().hash.get(), Some(hash));
    }

    #[test]
    fn secret_key_caches_the_public_key_hash() {
        let key = SecretKey::from_seed(&KEYS.bytes("seed")).unwrap();
        let pk = key.public_key();
        assert!(key.public_key_hash.get().is_none());
        assert!(pk.hash.get().is_none());

        let hash = key.public_key_hash();
        assert_eq!(hash, pk.hash());
        assert!(std::ptr::eq(hash, key.public_key_hash()));
        assert_eq!(key.public_key().hash.get(), Some(hash));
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
        for index in [0, 16, 48] {
            let mut bytes = decode::<STORED_KEY_SIZE>(stored).unwrap();
            bytes[index] ^= 1;
            let encoded = URL_SAFE_NO_PAD.encode(bytes);
            assert!(matches!(
                SecretKey::decrypt(encoded.as_bytes(), &pw),
                Err(Error::InvalidKey)
            ));
        }
        assert!(Passphrase::new("").is_err());
        assert!(Passphrase::new("\u{feff}sample").is_err());
    }
}
