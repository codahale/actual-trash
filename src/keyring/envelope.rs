//! Passphrase handling, Argon2id parameters, and encrypted keyring
//! envelope framing (`KEYS.md §6`).
use std::{
    fmt,
    io::Read,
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

use super::{Error, MAX_PASSPHRASE_LEN, Result};
use crate::keys::hkdf_expand;

pub(super) const ENVELOPE_MAGIC: &[u8; 7] = b"ATSKDB\x01";
pub(super) const MAGIC_RANGE: Range<usize> = 0..7;
pub(super) const MEMORY_KIB: Range<usize> = MAGIC_RANGE.end..MAGIC_RANGE.end + 4;
pub(super) const ITERATIONS: Range<usize> = MEMORY_KIB.end..MEMORY_KIB.end + 4;
pub(super) const LANES: Range<usize> = ITERATIONS.end..ITERATIONS.end + 4;
pub(super) const SALT: Range<usize> = LANES.end..LANES.end + 16;
pub(super) const HEADER: Range<usize> = 0..SALT.end;
pub(super) const KEY_COMMITMENT: Range<usize> = HEADER.end..HEADER.end + 64;
pub(super) const AD: Range<usize> = 0..KEY_COMMITMENT.end;
pub(super) const MIN_ENVELOPE_SIZE: usize = AD.end + AesGcm::TAG_SIZE;
pub(super) const MAX_ENVELOPE_SIZE: usize = 64 * 1024 * 1024;
const KEYRING_KDF_LABEL: &[u8] = b"actual-trash kdf:secret-keyring";

const _: () = assert!(HEADER.end == 35);
const _: () = assert!(AD.end == 99);
const _: () = assert!(MIN_ENVELOPE_SIZE == 115);

/// Settings that control the cost of trying a passphrase on an encrypted
/// keyring (`KEYS.md §6`).
///
/// The default is 65,536 KiB (64 MiB) of memory, 3 passes, and 4 lanes. Pass
/// custom settings when creating a new keyring via
/// [`super::Keyring::unlock_or_create`]; unlocking reads them back from the
/// envelope header automatically.
///
/// # Examples
///
/// ```
/// use actual_trash::keyring::Argon2Params;
///
/// let params = Argon2Params::new(32_768, 2, 1)?;
/// assert_eq!(params.memory_kib(), 32_768);
/// assert_eq!(params.iterations(), 2);
/// assert_eq!(params.lanes(), 1);
/// # Ok::<(), actual_trash::keyring::Error>(())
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
    pub fn new(memory_kib: u32, iterations: u32, lanes: u32) -> Result<Self> {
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
        header[MAGIC_RANGE].copy_from_slice(ENVELOPE_MAGIC);
        header[MEMORY_KIB].copy_from_slice(&self.memory_kib().to_be_bytes());
        header[ITERATIONS].copy_from_slice(&self.iterations().to_be_bytes());
        header[LANES].copy_from_slice(&self.lanes().to_be_bytes());
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::new(65_536, 3, 4).unwrap()
    }
}

/// A passphrase for protecting and unlocking a [`super::Keyring`] (`KEYS.md §6`).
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
    pub fn new(text: &str) -> Result<Self> {
        if text.starts_with('\u{feff}') || !(1..=MAX_PASSPHRASE_LEN).contains(&text.len()) {
            return Err(Error::InvalidPassphrase);
        }
        Ok(Self(Zeroizing::new(text.to_owned())))
    }

    /// Parse a passphrase from raw file or stdin input bytes following the
    /// `KEYS.md §6` framing rules.
    ///
    /// Rejects inputs longer than `MAX_PASSPHRASE_LEN + 2` bytes, removes at
    /// most one trailing `\r\n` or `\n` (preserving a lone trailing `\r` and
    /// any embedded newlines), validates raw UTF-8 without normalization or
    /// trimming, and enforces [`Self::new`] rules.
    ///
    /// # Errors
    /// Returns [`Error::InvalidPassphrase`] if the input is not valid UTF-8,
    /// begins with a UTF-8 BOM, is empty after removing one trailing line
    /// ending, or exceeds [`MAX_PASSPHRASE_LEN`] bytes.
    pub fn from_input_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PASSPHRASE_LEN + 2 {
            return Err(Error::InvalidPassphrase);
        }
        let trimmed = bytes
            .strip_suffix(b"\r\n")
            .or_else(|| bytes.strip_suffix(b"\n"))
            .unwrap_or(bytes);
        let text = std::str::from_utf8(trimmed).map_err(|_| Error::InvalidPassphrase)?;
        Self::new(text)
    }

    /// Read and validate a passphrase from a file or stdin reader following
    /// the `KEYS.md §6` framing rules.
    ///
    /// Reads at most `MAX_PASSPHRASE_LEN + 3` bytes into a zeroized buffer,
    /// rejecting immediately if `MAX_PASSPHRASE_LEN + 3` bytes are read, then
    /// delegates to [`Self::from_input_bytes`].
    ///
    /// # Errors
    /// Returns [`Error::Io`] on a read failure or [`Error::InvalidPassphrase`]
    /// if the input violates `KEYS.md §6` passphrase rules.
    pub fn from_reader(reader: impl Read) -> Result<Self> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE_LEN + 3));
        reader
            .take((MAX_PASSPHRASE_LEN + 3) as u64)
            .read_to_end(&mut bytes)?;
        Self::from_input_bytes(&bytes)
    }

    /// Return the raw UTF-8 bytes of the validated passphrase.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    #[cfg(test)]
    fn as_str(&self) -> &str {
        self.0.as_str()
    }

    fn derive_envelope_keys(
        &self,
        params: Argon2Params,
        header: &[u8],
    ) -> Result<([u8; 64], AesGcm)> {
        let salt: &[u8; 16] = header[SALT].try_into().unwrap();
        let mut ikm = Zeroizing::new([0u8; 32]);
        argon2::derive(
            &params.0,
            self.0.as_bytes(),
            salt,
            params.memory_kib() as usize * 1024,
            &mut *ikm,
        )
        .map_err(|err| {
            debug_assert_eq!(err, PasswordHashError::AllocationFailed);
            Error::Protocol(crate::Error::Cryptography)
        })?;
        let mut info = [0u8; KEYRING_KDF_LABEL.len() + HEADER.end];
        info[..KEYRING_KDF_LABEL.len()].copy_from_slice(KEYRING_KDF_LABEL);
        info[KEYRING_KDF_LABEL.len()..].copy_from_slice(header);
        let derived = hkdf_expand::<96>(&Hkdf::<Sha512>::new(None, &*ikm), &info);
        let kcm: [u8; 64] = derived[..64].try_into().unwrap();
        let kw: &[u8; 32] = derived[64..].try_into().unwrap();
        Ok((kcm, AesGcm::new(kw).unwrap()))
    }
}

/// Validate the 35-byte envelope header (`magic ‖ version ‖ m ‖ t ‖ p ‖ salt`)
/// and return its bounded [`Argon2Params`].
pub(super) fn parse_header_prefix(header: &[u8; HEADER.end]) -> Result<Argon2Params> {
    if &header[MAGIC_RANGE] != ENVELOPE_MAGIC {
        return Err(Error::UnlockFailed);
    }
    let m = u32::from_be_bytes(header[MEMORY_KIB].try_into().unwrap());
    let t = u32::from_be_bytes(header[ITERATIONS].try_into().unwrap());
    let p = u32::from_be_bytes(header[LANES].try_into().unwrap());
    Argon2Params::new(m, t, p).map_err(|_| Error::UnlockFailed)
}

/// Validate a complete secret keyring envelope's length bounds, magic/version,
/// and Argon2id parameters without running key derivation.
pub(super) fn parse_envelope_header(bytes: &[u8]) -> Result<Argon2Params> {
    if bytes.len() > MAX_ENVELOPE_SIZE {
        return Err(Error::TooLarge);
    }
    if bytes.len() < MIN_ENVELOPE_SIZE {
        return Err(Error::UnlockFailed);
    }
    let header: &[u8; HEADER.end] = bytes[HEADER].try_into().unwrap();
    parse_header_prefix(header)
}

/// Seal `plain` inside the secret keyring envelope using a fresh OS-random
/// 16-byte salt.
pub(super) fn seal_envelope(
    plain: &[u8],
    passphrase: &Passphrase,
    params: Argon2Params,
) -> Result<Vec<u8>> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|_| Error::Protocol(crate::Error::Randomness))?;
    seal_envelope_with_salt(plain, passphrase, params, &salt)
}

/// Seal `plain` inside the secret keyring envelope using an explicit 16-byte salt.
pub(super) fn seal_envelope_with_salt(
    plain: &[u8],
    passphrase: &Passphrase,
    params: Argon2Params,
    salt: &[u8; 16],
) -> Result<Vec<u8>> {
    let total_len = AD
        .end
        .checked_add(plain.len())
        .and_then(|n| n.checked_add(AesGcm::TAG_SIZE))
        .ok_or(Error::TooLarge)?;
    if total_len > MAX_ENVELOPE_SIZE {
        return Err(Error::TooLarge);
    }
    let mut out = vec![0u8; total_len];
    params.write_to(&mut out[HEADER]);
    out[SALT].copy_from_slice(salt);

    let (kcm, cipher) = passphrase.derive_envelope_keys(params, &out[HEADER])?;
    out[KEY_COMMITMENT].copy_from_slice(&kcm);

    let (ad, body) = out.split_at_mut(AD.end);
    let (ct, tag_slot) = body.split_at_mut(plain.len());
    ct.copy_from_slice(plain);
    let tag = cipher
        .encrypt_in_place(&[0u8; 12], ad, ct)
        .map_err(|_| Error::Protocol(crate::Error::Cryptography))?;
    tag_slot.copy_from_slice(&tag);
    Ok(out)
}

/// Open an already header-validated secret keyring envelope.
pub(super) fn open_envelope_with_params(
    ciphertext: &[u8],
    passphrase: &Passphrase,
    params: Argon2Params,
) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.len() > MAX_ENVELOPE_SIZE {
        return Err(Error::TooLarge);
    }
    if ciphertext.len() < MIN_ENVELOPE_SIZE {
        return Err(Error::UnlockFailed);
    }
    let (kcm, cipher) = passphrase.derive_envelope_keys(params, &ciphertext[HEADER])?;
    if !bool::from(kcm.ct_eq(&ciphertext[KEY_COMMITMENT])) {
        return Err(Error::UnlockFailed);
    }
    let plain_len = ciphertext.len() - AD.end - AesGcm::TAG_SIZE;
    let mut plain = Zeroizing::new(ciphertext[AD.end..AD.end + plain_len].to_vec());
    let tag: &[u8; AesGcm::TAG_SIZE] = ciphertext[AD.end + plain_len..].try_into().unwrap();
    cipher
        .decrypt_in_place(&[0u8; 12], &ciphertext[AD], &mut plain, tag)
        .map_err(|_| Error::UnlockFailed)?;
    Ok(plain)
}

#[cfg(test)]
fn open_envelope(
    ciphertext: &[u8],
    passphrase: &Passphrase,
) -> Result<(Argon2Params, Zeroizing<Vec<u8>>)> {
    let params = parse_envelope_header(ciphertext)?;
    let plain = open_envelope_with_params(ciphertext, passphrase, params)?;
    Ok((params, plain))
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
        assert_eq!(Passphrase::new(unchanged).unwrap().as_str(), unchanged);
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
    fn envelope_vectors() {
        let pw = Passphrase::new(KEYS.field("passphrase")).unwrap();
        let salt = KEYS.bytes("salt");
        let payload = KEYS.bytes_vec("keyring_payload");
        for (field, expected_plain, params) in [
            (
                "keyring_envelope",
                payload.as_slice(),
                Argon2Params::default(),
            ),
            (
                "keyring_envelope_custom",
                payload.as_slice(),
                Argon2Params::new(81_921, 2, 3).unwrap(),
            ),
            ("keyring_envelope_empty", &[][..], Argon2Params::default()),
        ] {
            let sealed = seal_envelope_with_salt(expected_plain, &pw, params, &salt).unwrap();
            assert_eq!(sealed, KEYS.bytes_vec(field));
            assert_eq!(parse_envelope_header(&sealed).unwrap(), params);
            let (got_params, plain) = open_envelope(&sealed, &pw).unwrap();
            assert_eq!(got_params, params);
            assert_eq!(plain.as_slice(), expected_plain);
        }
    }

    #[test]
    fn argon2_cost_bounds_and_envelope_lengths() {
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
            let mut bytes = [0u8; MIN_ENVELOPE_SIZE];
            bytes[MAGIC_RANGE].copy_from_slice(ENVELOPE_MAGIC);
            bytes[MEMORY_KIB].copy_from_slice(&m.to_be_bytes());
            bytes[ITERATIONS].copy_from_slice(&t.to_be_bytes());
            bytes[LANES].copy_from_slice(&p.to_be_bytes());
            assert!(matches!(
                parse_envelope_header(&bytes),
                Err(Error::UnlockFailed)
            ));
            assert!(matches!(
                open_envelope(&bytes, &pw),
                Err(Error::UnlockFailed)
            ));
        }

        // Truncated envelopes reject before Argon2id.
        for bad_len in [0, 7, 35, MIN_ENVELOPE_SIZE - 1] {
            let mut bytes = vec![0u8; bad_len];
            let copy = bad_len.min(ENVELOPE_MAGIC.len());
            bytes[..copy].copy_from_slice(&ENVELOPE_MAGIC[..copy]);
            assert!(matches!(
                parse_envelope_header(&bytes),
                Err(Error::UnlockFailed)
            ));
            assert!(matches!(
                open_envelope(&bytes, &pw),
                Err(Error::UnlockFailed)
            ));
        }
    }

    #[test]
    fn envelope_rejection() {
        let pw = Passphrase::new(KEYS.field("passphrase")).unwrap();
        let wrong = Passphrase::new("different").unwrap();
        let bytes = KEYS.bytes_vec("keyring_envelope");
        assert!(matches!(
            open_envelope(&bytes, &wrong),
            Err(Error::UnlockFailed)
        ));
        for index in [
            MAGIC_RANGE.start,
            MAGIC_RANGE.end - 1,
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
            assert!(
                matches!(open_envelope(&mutated, &pw), Err(Error::UnlockFailed)),
                "byte {index} should fail authentication"
            );
        }
        assert!(matches!(
            Passphrase::new("\u{feff}sample"),
            Err(Error::InvalidPassphrase)
        ));
    }
}

#[cfg(test)]
mod properties {
    use proptest::prelude::*;

    use super::*;
    use crate::proptest_config;

    fn check_passphrase_model(raw: &[u8]) {
        let res_bytes = Passphrase::from_input_bytes(raw);
        let res_reader = Passphrase::from_reader(raw);

        let expected_ok = if raw.len() > MAX_PASSPHRASE_LEN + 2 {
            false
        } else {
            let trimmed = raw
                .strip_suffix(b"\r\n")
                .or_else(|| raw.strip_suffix(b"\n"))
                .unwrap_or(raw);
            !trimmed.is_empty()
                && trimmed.len() <= MAX_PASSPHRASE_LEN
                && std::str::from_utf8(trimmed).is_ok_and(|s| !s.starts_with('\u{feff}'))
        };
        assert_eq!(res_bytes.is_ok(), expected_ok, "raw len={}", raw.len());
        assert_eq!(res_reader.is_ok(), expected_ok, "raw len={}", raw.len());
        match (res_bytes, res_reader) {
            (Ok(pw_b), Ok(pw_r)) => {
                let trimmed = raw
                    .strip_suffix(b"\r\n")
                    .or_else(|| raw.strip_suffix(b"\n"))
                    .unwrap_or(raw);
                let direct = Passphrase::new(std::str::from_utf8(trimmed).unwrap()).unwrap();
                assert_eq!(pw_b, direct);
                assert_eq!(pw_r, direct);
            }
            (Err(Error::InvalidPassphrase), Err(Error::InvalidPassphrase)) => {}
            (a, b) => panic!("unexpected mismatch: bytes={a:?}, reader={b:?}"),
        }
    }

    fn passphrase_candidates() -> impl Strategy<Value = Vec<u8>> {
        const SUFFIXES: [&[u8]; 6] = [b"", b"\n", b"\r", b"\r\n", b"\r\r\n", b"\n\n"];
        let suffix = prop::sample::select(&SUFFIXES[..]);
        let raw = prop::collection::vec(any::<u8>(), 0..=32);
        let near_limit = (
            prop::sample::select(
                &[
                    MAX_PASSPHRASE_LEN - 1,
                    MAX_PASSPHRASE_LEN,
                    MAX_PASSPHRASE_LEN + 1,
                ][..],
            ),
            suffix.clone(),
        )
            .prop_map(|(len, sfx)| {
                let mut v = vec![b'a'; len];
                v.extend_from_slice(sfx);
                v
            });
        let with_bom = (raw.clone(), suffix.clone()).prop_map(|(body, sfx)| {
            let mut v = b"\xef\xbb\xbf".to_vec();
            v.extend_from_slice(&body);
            v.extend_from_slice(sfx);
            v
        });
        let with_suffix = (raw.clone(), suffix).prop_map(|(mut body, sfx)| {
            body.extend_from_slice(sfx);
            body
        });
        prop_oneof![raw, near_limit, with_bom, with_suffix]
    }

    #[test]
    fn passphrase_input_matches_spec_model() {
        proptest!(
            proptest_config(64, file!()),
            |(candidate in passphrase_candidates())| {
                check_passphrase_model(&candidate);
            }
        );
    }
}
