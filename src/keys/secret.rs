//! Secret key set (`.key`) management, lazy ML-KEM expansion, and encryption/decryption (§§4.1, 4.3).
use std::{collections::HashSet, fmt, sync::OnceLock};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use verified_garbage::{
    aead::aes_gcm::AesGcm, error::SlhDsaError, mlkem1024::DecapsulationKey1024,
    slhdsa_shake_256s::SigningKey256s,
};
use zeroize::Zeroizing;

use super::{
    Argon2Params, Identity, KEM_SEED_SIZE, KemPublicKey, Passphrase, PublicKeySet, Recipient,
    SLH_SECRET_KEY_SIZE, SLH_SEED_SIZE, SLH_SIGNATURE_SIZE,
    public::{PUB_ENTRY_SIZE, PUB_SIG_CTX, PUB_VERSION},
    storage::{
        AD, HEADER, KEM_RECORD_SIZE, KEY_COMMITMENT, SALT, STORED_MAX_SIZE, STORED_MIN_PLAIN,
        STORED_MIN_SIZE, decode_stored_bytes,
    },
};
use crate::{Error, MAX_KEM_KEYS, boxed::ZeroizingBox};

struct SecretKemKey {
    seed: Zeroizing<[u8; KEM_SEED_SIZE]>,
    not_before: u64,
    not_after: u64,
    expanded: OnceLock<Box<(DecapsulationKey1024, Recipient)>>,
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
        Ok(self.expanded.get_or_init(|| Box::new((dk, recipient))))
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

impl SecretKey {
    /// Length of a raw `SLH-DSA-SHAKE-256s` secret key in bytes (`128`).
    pub const SLH_SECRET_KEY_SIZE: usize = SLH_SECRET_KEY_SIZE;
    /// Length of a FIPS 203 `ML-KEM-1024` seed (`d ‖ z`) in bytes (`64`).
    pub const KEM_SEED_SIZE: usize = KEM_SEED_SIZE;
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

    /// Reconstruct a secret key set from locally authenticated raw parts
    /// (`sk = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root` and `0..=255` timed KEM
    /// seeds).
    ///
    /// Validates `kem_records.len() <= MAX_KEM_KEYS`, `not_before < not_after`,
    /// and distinct 32-byte `d` prefixes (`seed[0..32]`). Does not recompute
    /// `PK.root` from `(SK.seed, PK.seed)` or expand ML-KEM seeds; callers
    /// MUST only pass keys loaded from authenticated local storage (use
    /// [`Self::from_raw_slh_key`] when importing unauthenticated raw keys).
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] if there are more than
    /// [`crate::MAX_KEM_KEYS`] records, any window has `not_before >= not_after`,
    /// or two records share the same 32-byte `d` seed prefix.
    pub fn from_trusted_parts(
        sk_bytes: &[u8; SLH_SECRET_KEY_SIZE],
        kem_records: &[([u8; KEM_SEED_SIZE], u64, u64)],
    ) -> Result<Self, Error> {
        if kem_records.len() > MAX_KEM_KEYS {
            return Err(Error::InvalidKey);
        }
        let sk = SigningKey256s::from_bytes(sk_bytes);
        let mut kem_keys = Vec::with_capacity(kem_records.len());
        let mut seen_d: HashSet<[u8; 32]> = HashSet::with_capacity(kem_records.len());
        for &(seed, not_before, not_after) in kem_records {
            let d: [u8; 32] = seed[..32].try_into().unwrap();
            if not_before >= not_after || !seen_d.insert(d) {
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

    fn from_signing_key(sk: SigningKey256s, kem_keys: Vec<SecretKemKey>) -> Self {
        let identity = Identity::from_bytes(*sk.verifying_key().as_bytes());
        Self(Box::new(SecretKeyInner {
            sk,
            identity,
            kem_keys,
        }))
    }

    #[cfg(test)]
    pub(super) fn raw_slh_bytes(&self) -> &[u8; SLH_SECRET_KEY_SIZE] {
        self.0.sk.as_bytes()
    }

    /// Return the raw 128-byte `SLH-DSA-SHAKE-256s` secret key
    /// (`SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`) for authenticated local storage.
    pub fn slh_secret_key_bytes(&self) -> &[u8; SLH_SECRET_KEY_SIZE] {
        self.0.sk.as_bytes()
    }

    /// Iterate over all stored `ML-KEM-1024` confidentiality key records
    /// `(kem_seed, not_before, not_after)` without expanding them.
    pub fn kem_key_records(
        &self,
    ) -> impl ExactSizeIterator<Item = (&[u8; KEM_SEED_SIZE], u64, u64)> {
        self.0
            .kem_keys
            .iter()
            .map(|record| (&*record.seed, record.not_before, record.not_after))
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

    pub(super) fn build_public_key_set(
        &self,
        test_rnd: Option<&[u8; 32]>,
    ) -> Result<PublicKeySet, Error> {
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
            Some(rnd) => ZeroizingBox::from_boxed(Box::new(
                self.0
                    .sk
                    .sign_with_randomness(&raw, PUB_SIG_CTX, rnd)
                    .map_err(|_| Error::Cryptography)?,
            )),
            None => self.sign_bytes(&raw, PUB_SIG_CTX)?,
        };
        raw.extend_from_slice(&*sig);

        Ok(PublicKeySet::from_verified_parts(
            self.0.identity,
            kem_keys,
            raw,
        ))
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
    ) -> Result<ZeroizingBox<SLH_SIGNATURE_SIZE>, Error> {
        debug_assert!(context.len() <= u8::MAX as usize);
        self.0
            .sk
            .sign(message, context)
            .map(|sig| ZeroizingBox::from_boxed(Box::new(sig)))
            .map_err(|err| match err {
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
    ) -> Box<[u8; SLH_SIGNATURE_SIZE]> {
        Box::new(
            self.0
                .sk
                .sign_with_randomness(message, context, rnd)
                .unwrap(),
        )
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

    pub(super) fn encrypt_with_salt(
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
