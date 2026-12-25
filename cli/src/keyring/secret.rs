//! Encrypted in-memory SQLite secret keyring (`secret.db.enc`).
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::Write,
    ops::Range,
};

use actual_trash::{Argon2Params, Identity, MAX_KEM_KEYS, Passphrase, SecretKey};
use rusqlite::{
    Connection, MAIN_DB, OptionalExtension, params,
    serialize::{Data, OwnedData},
};
use subtle::ConstantTimeEq;
use verified_garbage::{
    aead::aes_gcm::AesGcm,
    error::PasswordHashError,
    hashes::sha512::Sha512,
    kdf::{argon2, hkdf::Hkdf},
};
use zeroize::{Zeroize, Zeroizing};

use super::{
    DataDir, IdentityRef, encode_identity_hex, public::timestamp_to_i64, validate_nickname,
};
use crate::{Result, args::Password};

const MAGIC: &[u8; 7] = b"ATSKDB\x01";
const MAGIC_RANGE: Range<usize> = 0..7;
const MEMORY_KIB: Range<usize> = 7..11;
const ITERATIONS: Range<usize> = 11..15;
const LANES: Range<usize> = 15..19;
const SALT: Range<usize> = 19..35;
const HEADER: Range<usize> = 0..35;
const KEY_COMMITMENT: Range<usize> = 35..99;
const AD: Range<usize> = 0..99;
const MIN_FILE_SIZE: usize = AD.end + AesGcm::TAG_SIZE;
const MAX_FILE_SIZE: usize = 64 * 1024 * 1024;
const KEYRING_KDF_LABEL: &[u8] = b"actual-trash kdf:secret-keyring";

const SECRET_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS secret_identities (
    vk         BLOB    PRIMARY KEY CHECK (length(vk) = 64),
    sk         BLOB    NOT NULL CHECK (length(sk) = 128),
    is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    created_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_secret_identities_default
    ON secret_identities (is_default) WHERE is_default = 1;

CREATE TABLE IF NOT EXISTS secret_kem_keys (
    vk         BLOB    NOT NULL REFERENCES secret_identities(vk) ON DELETE CASCADE,
    kem_seed   BLOB    NOT NULL CHECK (length(kem_seed) = 64),
    d_prefix   BLOB    NOT NULL CHECK (length(d_prefix) = 32),
    not_before INTEGER NOT NULL,
    not_after  INTEGER NOT NULL,
    PRIMARY KEY (vk, d_prefix),
    CHECK (not_before < not_after)
);

CREATE TABLE IF NOT EXISTS nicknames (
    nickname TEXT PRIMARY KEY,
    vk       BLOB NOT NULL CHECK (length(vk) = 64)
);

CREATE INDEX IF NOT EXISTS idx_nicknames_vk
    ON nicknames (vk);
";

struct ZeroizingOwnedData(OwnedData);

impl Drop for ZeroizingOwnedData {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// An unlocked in-memory handle to `secret.db.enc`.
pub(crate) struct SecretKeyring {
    dir: DataDir,
    _lock: File,
    conn: Connection,
    params: Argon2Params,
    passphrase: Passphrase,
    read_only: bool,
}

impl Drop for SecretKeyring {
    fn drop(&mut self) {
        if !self.read_only {
            let _ = self.conn.execute_batch(
                "PRAGMA secure_delete = ON; \
                 DELETE FROM secret_kem_keys; \
                 DELETE FROM secret_identities;",
            );
        }
    }
}

impl SecretKeyring {
    /// Unlock `secret.db.enc` for read-only operations (shared lock).
    pub(crate) fn open_read_only(dir: &DataDir, password: &Password) -> Result<Self> {
        let path = dir.secret_db_path();
        if !path.exists() {
            return Err("secret keyring does not exist; run `actual-trash keygen` first".into());
        }
        let lock = acquire_lock(dir, false)?;
        let ciphertext = read_secret_file(&path)?;
        let params = parse_header_params(&ciphertext)?;
        let passphrase = password.read()?;
        let conn = decrypt_to_memory(&ciphertext, &passphrase, params, true)?;
        Ok(Self {
            dir: dir.clone(),
            _lock: lock,
            conn,
            params,
            passphrase,
            read_only: true,
        })
    }

    /// Unlock an existing `secret.db.enc` for read-write mutations (exclusive lock).
    pub(crate) fn open_existing_rw(dir: &DataDir, password: &Password) -> Result<Self> {
        let path = dir.secret_db_path();
        if !path.exists() {
            return Err("secret keyring does not exist; run `actual-trash keygen` first".into());
        }
        let lock = acquire_lock(dir, true)?;
        let ciphertext = read_secret_file(&path)?;
        let params = parse_header_params(&ciphertext)?;
        let passphrase = password.read()?;
        let conn = decrypt_to_memory(&ciphertext, &passphrase, params, false)?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SECRET_SCHEMA)?;
        Ok(Self {
            dir: dir.clone(),
            _lock: lock,
            conn,
            params,
            passphrase,
            read_only: false,
        })
    }

    /// Unlock `secret.db.enc` for read-write mutations, or create a fresh
    /// in-memory database if `secret.db.enc` does not yet exist.
    ///
    /// Returns `(keyring, created_new)`. If `custom_params` is `Some` and
    /// `secret.db.enc` already exists, returns an error so Argon2id settings
    /// are never silently ignored.
    pub(crate) fn open_or_create_rw(
        dir: &DataDir,
        password: &Password,
        custom_params: Option<Argon2Params>,
    ) -> Result<(Self, bool)> {
        dir.ensure_exists()?;
        let lock = acquire_lock(dir, true)?;
        let path = dir.secret_db_path();
        if path.exists() {
            if custom_params.is_some() {
                return Err(
                    "secret keyring already exists; Argon2id parameters can only be set when creating a new keyring"
                        .into(),
                );
            }
            let ciphertext = read_secret_file(&path)?;
            let params = parse_header_params(&ciphertext)?;
            let passphrase = password.read()?;
            let conn = decrypt_to_memory(&ciphertext, &passphrase, params, false)?;
            conn.pragma_update(None, "foreign_keys", "ON")?;
            conn.execute_batch(SECRET_SCHEMA)?;
            Ok((
                Self {
                    dir: dir.clone(),
                    _lock: lock,
                    conn,
                    params,
                    passphrase,
                    read_only: false,
                },
                false,
            ))
        } else {
            let params = custom_params.unwrap_or_default();
            let passphrase = password.read_new()?;
            let conn = Connection::open_in_memory()?;
            conn.pragma_update(None, "foreign_keys", "ON")?;
            conn.execute_batch(SECRET_SCHEMA)?;
            Ok((
                Self {
                    dir: dir.clone(),
                    _lock: lock,
                    conn,
                    params,
                    passphrase,
                    read_only: false,
                },
                true,
            ))
        }
    }

    /// Serialize the in-memory SQLite database, re-encrypt it with a fresh salt,
    /// and atomically replace `secret.db.enc`.
    pub(crate) fn save(&mut self) -> Result<()> {
        if self.read_only {
            return Err("internal error: cannot save read-only secret keyring".into());
        }
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|_| "operating system randomness failed")?;
        let sealed = match self.conn.serialize(MAIN_DB)? {
            Data::Owned(owned) => {
                let data = ZeroizingOwnedData(owned);
                encrypt_db_bytes(&data.0, &self.passphrase, self.params, &salt)?
            }
            Data::Shared(shared) => {
                encrypt_db_bytes(&shared, &self.passphrase, self.params, &salt)?
            }
        };
        write_atomic_private(&self.dir, &sealed)?;
        Ok(())
    }

    /// Insert a newly generated [`SecretKey`], optional nicknames, and default
    /// flag into `secret.db`. Returns `true` if the identity is now the default.
    pub(crate) fn insert_secret_key(
        &mut self,
        sk: &SecretKey,
        now: u64,
        set_default: bool,
        nicknames: &[String],
    ) -> Result<bool> {
        validate_unique_nickname_batch(nicknames)?;
        let id = sk.identity();
        let vk = id.as_bytes().as_slice();
        let now_i64 = timestamp_to_i64(now)?;

        let tx = self.conn.transaction()?;
        for nick in nicknames {
            if tx
                .query_row(
                    "SELECT 1 FROM nicknames WHERE nickname = ?1",
                    [nick],
                    |_| Ok(()),
                )
                .optional()?
                .is_some()
            {
                return Err(format!("nickname {nick:?} is already in use").into());
            }
        }

        let has_default: bool = tx
            .query_row(
                "SELECT 1 FROM secret_identities WHERE is_default = 1",
                [],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        let make_default = set_default || !has_default;
        if make_default {
            tx.execute(
                "UPDATE secret_identities SET is_default = 0 WHERE is_default = 1",
                [],
            )?;
        }

        tx.execute(
            "INSERT INTO secret_identities (vk, sk, is_default, created_at) \
             VALUES (?1, ?2, ?3, ?4)",
            params![
                vk,
                sk.slh_secret_key_bytes().as_slice(),
                i64::from(make_default),
                now_i64,
            ],
        )?;

        for (seed, not_before, not_after) in sk.kem_key_records() {
            let nb = timestamp_to_i64(not_before)?;
            let na = timestamp_to_i64(not_after)?;
            tx.execute(
                "INSERT INTO secret_kem_keys (vk, kem_seed, d_prefix, not_before, not_after) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![vk, seed.as_slice(), &seed[..32], nb, na],
            )?;
        }

        for nick in nicknames {
            tx.execute(
                "INSERT INTO nicknames (nickname, vk) VALUES (?1, ?2)",
                params![nick, vk],
            )?;
        }

        tx.commit()?;
        Ok(make_default)
    }

    /// Return the default secret identity (`is_default = 1`), if any.
    pub(crate) fn default_identity(&self) -> Result<Option<Identity>> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT vk FROM secret_identities WHERE is_default = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        bytes
            .map(|b| {
                let arr: [u8; Identity::SIZE] = b
                    .try_into()
                    .map_err(|_| "corrupt secret keyring: invalid identity length")?;
                Ok(Identity::from_bytes(arr))
            })
            .transpose()
    }

    /// Set `id` as the default secret identity (`is_default = 1`).
    pub(crate) fn set_default_identity(&mut self, id: Identity) -> Result<()> {
        if !self.contains_secret_identity(id)? {
            return Err(format!(
                "identity {} does not have a secret key",
                encode_identity_hex(&id)
            )
            .into());
        }
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE secret_identities SET is_default = 0 WHERE is_default = 1",
            [],
        )?;
        tx.execute(
            "UPDATE secret_identities SET is_default = 1 WHERE vk = ?1",
            [id.as_bytes().as_slice()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Return `true` if `id` exists in `secret_identities`.
    pub(crate) fn contains_secret_identity(&self, id: Identity) -> Result<bool> {
        let exists = self
            .conn
            .query_row(
                "SELECT 1 FROM secret_identities WHERE vk = ?1",
                [id.as_bytes().as_slice()],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        Ok(exists)
    }

    /// Load a single [`SecretKey`] by identity.
    pub(crate) fn load_secret_key(&self, id: Identity) -> Result<SecretKey> {
        let vk = id.as_bytes().as_slice();
        let sk_vec: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT sk FROM secret_identities WHERE vk = ?1",
                [vk],
                |row| row.get(0),
            )
            .optional()?;
        let Some(sk_vec) = sk_vec else {
            return Err(format!(
                "identity {} does not have a secret key",
                encode_identity_hex(&id)
            )
            .into());
        };
        let sk_vec = Zeroizing::new(sk_vec);
        let sk_arr = Zeroizing::new(
            <[u8; SecretKey::SLH_SECRET_KEY_SIZE]>::try_from(sk_vec.as_slice())
                .map_err(|_| "corrupt secret keyring: invalid signing key length")?,
        );

        let kem_count: usize = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM secret_kem_keys WHERE vk = ?1",
                [vk],
                |row| row.get::<_, i64>(0),
            )?
            .try_into()
            .map_err(|_| "corrupt secret keyring: invalid KEM key count")?;
        if kem_count > MAX_KEM_KEYS {
            return Err("corrupt secret keyring: too many KEM keys".into());
        }

        let mut stmt = self.conn.prepare(
            "SELECT kem_seed, not_before, not_after FROM secret_kem_keys \
             WHERE vk = ?1 ORDER BY rowid ASC",
        )?;
        let rows = stmt.query_map([vk], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut records = Zeroizing::new(Vec::with_capacity(kem_count));
        for row in rows {
            let (seed_vec, nb, na) = row?;
            let seed_vec = Zeroizing::new(seed_vec);
            if seed_vec.len() != SecretKey::KEM_SEED_SIZE {
                return Err("corrupt secret keyring: invalid KEM seed length".into());
            }
            let nb = u64::try_from(nb).map_err(|_| "corrupt secret keyring: negative timestamp")?;
            let na = u64::try_from(na).map_err(|_| "corrupt secret keyring: negative timestamp")?;
            records.push(([0u8; SecretKey::KEM_SEED_SIZE], nb, na));
            records.last_mut().unwrap().0.copy_from_slice(&seed_vec);
        }

        let key = SecretKey::from_trusted_parts(&sk_arr, &records)
            .map_err(|_| "corrupt secret keyring: invalid secret key record")?;
        if key.identity() != id {
            return Err("corrupt secret keyring: secret key does not match identity".into());
        }
        Ok(key)
    }

    /// Load all secret keys, ordered with `is_default = 1` first, then by
    /// creation order and `vk`.
    pub(crate) fn load_all_secret_keys_default_first(&self) -> Result<Vec<SecretKey>> {
        let mut stmt = self.conn.prepare(
            "SELECT vk FROM secret_identities ORDER BY is_default DESC, created_at ASC, vk ASC",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            let bytes = row?;
            let arr: [u8; Identity::SIZE] = bytes
                .try_into()
                .map_err(|_| "corrupt secret keyring: invalid identity length")?;
            ids.push(Identity::from_bytes(arr));
        }
        let mut keys = Vec::with_capacity(ids.len());
        for id in ids {
            keys.push(self.load_secret_key(id)?);
        }
        Ok(keys)
    }

    /// Resolve a raw UTF-8 nickname to its `Identity`.
    pub(crate) fn resolve_nickname(&self, nickname: &str) -> Result<Option<Identity>> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT vk FROM nicknames WHERE nickname = ?1",
                [nickname],
                |row| row.get(0),
            )
            .optional()?;
        bytes
            .map(|b| {
                let arr: [u8; Identity::SIZE] = b
                    .try_into()
                    .map_err(|_| "corrupt secret keyring: invalid identity length")?;
                Ok(Identity::from_bytes(arr))
            })
            .transpose()
    }

    /// Resolve a CLI identity argument (128-char hex `vk` or raw UTF-8 nickname).
    pub(crate) fn resolve_identity_ref(&self, raw: &str) -> Result<Identity> {
        match IdentityRef::parse(raw)? {
            IdentityRef::Hex(id) => Ok(id),
            IdentityRef::Nickname(nick) => self
                .resolve_nickname(nick)?
                .ok_or_else(|| format!("unknown nickname {nick:?}").into()),
        }
    }

    /// Return all nicknames bound to `id`, sorted by raw UTF-8 bytes.
    pub(crate) fn nicknames_for(&self, id: Identity) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT nickname FROM nicknames WHERE vk = ?1 ORDER BY nickname ASC")?;
        let rows = stmt.query_map([id.as_bytes().as_slice()], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Return all `(nickname, vk)` entries sorted by raw UTF-8 nickname bytes.
    pub(crate) fn all_nicknames(&self) -> Result<Vec<(String, Identity)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT nickname, vk FROM nicknames ORDER BY nickname ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (nick, bytes) = row?;
            let arr: [u8; Identity::SIZE] = bytes
                .try_into()
                .map_err(|_| "corrupt secret keyring: invalid identity length")?;
            out.push((nick, Identity::from_bytes(arr)));
        }
        Ok(out)
    }

    /// Bind one or more unique nicknames to `id`. Fails atomically if any
    /// nickname is invalid, duplicated in the batch, or already in use.
    pub(crate) fn add_nicknames(&mut self, id: Identity, nicknames: &[String]) -> Result<()> {
        validate_unique_nickname_batch(nicknames)?;
        if nicknames.is_empty() {
            return Ok(());
        }
        let vk = id.as_bytes().as_slice();
        let tx = self.conn.transaction()?;
        for nick in nicknames {
            if tx
                .query_row(
                    "SELECT 1 FROM nicknames WHERE nickname = ?1",
                    [nick],
                    |_| Ok(()),
                )
                .optional()?
                .is_some()
            {
                return Err(format!("nickname {nick:?} is already in use").into());
            }
            tx.execute(
                "INSERT INTO nicknames (nickname, vk) VALUES (?1, ?2)",
                params![nick, vk],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Remove a nickname, returning the `Identity` it belonged to.
    pub(crate) fn remove_nickname(&mut self, nickname: &str) -> Result<Identity> {
        validate_nickname(nickname)?;
        let tx = self.conn.transaction()?;
        let bytes: Option<Vec<u8>> = tx
            .query_row(
                "SELECT vk FROM nicknames WHERE nickname = ?1",
                [nickname],
                |row| row.get(0),
            )
            .optional()?;
        let Some(bytes) = bytes else {
            return Err(format!("unknown nickname {nickname:?}").into());
        };
        let arr: [u8; Identity::SIZE] = bytes
            .try_into()
            .map_err(|_| "corrupt secret keyring: invalid identity length")?;
        tx.execute("DELETE FROM nicknames WHERE nickname = ?1", [nickname])?;
        tx.commit()?;
        Ok(Identity::from_bytes(arr))
    }
}

fn validate_unique_nickname_batch(nicknames: &[String]) -> Result<()> {
    let mut seen = HashSet::with_capacity(nicknames.len());
    for nick in nicknames {
        validate_nickname(nick)?;
        if !seen.insert(nick.as_str()) {
            return Err(format!("duplicate nickname {nick:?}").into());
        }
    }
    Ok(())
}

fn acquire_lock(dir: &DataDir, exclusive: bool) -> Result<File> {
    let lock_path = dir.secret_lock_path();
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    if exclusive {
        file.lock()?;
    } else {
        file.lock_shared()?;
    }
    Ok(file)
}

fn read_secret_file(path: &std::path::Path) -> Result<Vec<u8>> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_FILE_SIZE as u64 {
        return Err("could not unlock secret keyring: file exceeds size limit".into());
    }
    let bytes = fs::read(path)?;
    if bytes.len() < MIN_FILE_SIZE || bytes.len() > MAX_FILE_SIZE {
        return Err(
            "could not unlock secret keyring. Check the keyring file and passphrase".into(),
        );
    }
    Ok(bytes)
}

fn parse_header_params(bytes: &[u8]) -> Result<Argon2Params> {
    if bytes.len() < MIN_FILE_SIZE || &bytes[MAGIC_RANGE] != MAGIC {
        return Err(
            "could not unlock secret keyring. Check the keyring file and passphrase".into(),
        );
    }
    let m = u32::from_be_bytes(bytes[MEMORY_KIB].try_into().unwrap());
    let t = u32::from_be_bytes(bytes[ITERATIONS].try_into().unwrap());
    let p = u32::from_be_bytes(bytes[LANES].try_into().unwrap());
    Argon2Params::new(m, t, p).map_err(|_| {
        "could not unlock secret keyring. Check the keyring file and passphrase".into()
    })
}

fn derive_keyring_keys(
    passphrase: &Passphrase,
    params: Argon2Params,
    header: &[u8],
) -> Result<([u8; 64], AesGcm)> {
    let salt: &[u8; 16] = header[SALT].try_into().unwrap();
    let argon_params = argon2::Params {
        variant: argon2::Variant::Argon2id,
        memory_kib: params.memory_kib(),
        iterations: params.iterations(),
        lanes: params.lanes(),
    };
    let mut ikm = Zeroizing::new([0u8; 32]);
    argon2::derive(
        &argon_params,
        passphrase.as_bytes(),
        salt,
        params.memory_kib() as usize * 1024,
        &mut *ikm,
    )
    .map_err(|err| {
        debug_assert_eq!(err, PasswordHashError::AllocationFailed);
        "Argon2id key derivation failed"
    })?;

    let mut info = [0u8; KEYRING_KDF_LABEL.len() + HEADER.end];
    info[..KEYRING_KDF_LABEL.len()].copy_from_slice(KEYRING_KDF_LABEL);
    info[KEYRING_KDF_LABEL.len()..].copy_from_slice(header);
    let mut derived = Zeroizing::new([0u8; 96]);
    Hkdf::<Sha512>::new(None, &*ikm)
        .expand(&info, &mut *derived)
        .map_err(|_| "HKDF expansion failed")?;

    let kcm: [u8; 64] = derived[..64].try_into().unwrap();
    let kw: &[u8; 32] = derived[64..].try_into().unwrap();
    let cipher = AesGcm::new(kw).unwrap();
    Ok((kcm, cipher))
}

fn encrypt_db_bytes(
    plain: &[u8],
    passphrase: &Passphrase,
    params: Argon2Params,
    salt: &[u8; 16],
) -> Result<Vec<u8>> {
    let total_len = AD
        .end
        .checked_add(plain.len())
        .and_then(|n| n.checked_add(AesGcm::TAG_SIZE))
        .ok_or("secret keyring exceeds size limit")?;
    if total_len > MAX_FILE_SIZE {
        return Err("secret keyring exceeds size limit".into());
    }
    let mut out = vec![0u8; total_len];
    out[MAGIC_RANGE].copy_from_slice(MAGIC);
    out[MEMORY_KIB].copy_from_slice(&params.memory_kib().to_be_bytes());
    out[ITERATIONS].copy_from_slice(&params.iterations().to_be_bytes());
    out[LANES].copy_from_slice(&params.lanes().to_be_bytes());
    out[SALT].copy_from_slice(salt);

    let (kcm, cipher) = derive_keyring_keys(passphrase, params, &out[HEADER])?;
    out[KEY_COMMITMENT].copy_from_slice(&kcm);

    let (ad, body) = out.split_at_mut(AD.end);
    let (ct, tag_slot) = body.split_at_mut(plain.len());
    ct.copy_from_slice(plain);
    let tag = cipher
        .encrypt_in_place(&[0u8; 12], ad, ct)
        .map_err(|_| "AES-GCM encryption failed")?;
    tag_slot.copy_from_slice(&tag);
    Ok(out)
}

fn deserialize_db(plain: &[u8], read_only: bool) -> Result<Connection> {
    let mut conn = Connection::open_in_memory()?;
    conn.deserialize_read_exact(MAIN_DB, plain, plain.len(), read_only)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    Ok(conn)
}

fn decrypt_to_memory(
    ciphertext: &[u8],
    passphrase: &Passphrase,
    params: Argon2Params,
    read_only: bool,
) -> Result<Connection> {
    let (kcm, cipher) = derive_keyring_keys(passphrase, params, &ciphertext[HEADER])?;
    if !bool::from(kcm.ct_eq(&ciphertext[KEY_COMMITMENT])) {
        return Err(
            "could not unlock secret keyring. Check the keyring file and passphrase".into(),
        );
    }
    let plain_len = ciphertext.len() - AD.end - AesGcm::TAG_SIZE;
    let mut plain = Zeroizing::new(ciphertext[AD.end..AD.end + plain_len].to_vec());
    let tag: &[u8; AesGcm::TAG_SIZE] = ciphertext[AD.end + plain_len..].try_into().unwrap();
    cipher
        .decrypt_in_place(&[0u8; 12], &ciphertext[AD], &mut plain, tag)
        .map_err(|_| "could not unlock secret keyring. Check the keyring file and passphrase")?;

    deserialize_db(&plain, read_only)
}

fn write_atomic_private(dir: &DataDir, data: &[u8]) -> Result<()> {
    let target = dir.secret_db_path();
    let mut tmp = tempfile::Builder::new()
        .prefix(".secret.db.enc.")
        .tempfile_in(dir.path())?;
    tmp.as_file_mut().write_all(data)?;
    tmp.as_file().sync_data()?;
    tmp.persist(&target).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_password(dir: &std::path::Path, text: &str) -> Password {
        let p = dir.join("pw");
        fs::write(&p, text).unwrap();
        Password {
            passphrase_file: Some(p),
        }
    }

    fn fast_params() -> Argon2Params {
        Argon2Params::new(32_768, 2, 1).unwrap()
    }

    #[test]
    fn secret_keyring_round_trip_default_ordering_and_fresh_salts() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::from_path(tmp.path().join("data"));
        let pw = test_password(tmp.path(), "correct horse");

        let mut sk1 = SecretKey::from_slh_seed(&[1u8; 96]);
        sk1.add_kem_seed(&[11u8; 64], 100, 200).unwrap();
        let mut sk2 = SecretKey::from_slh_seed(&[2u8; 96]);
        sk2.add_kem_seed(&[22u8; 64], 100, 200).unwrap();

        {
            let (mut ring, created) =
                SecretKeyring::open_or_create_rw(&data_dir, &pw, Some(fast_params())).unwrap();
            assert!(created);
            assert!(
                ring.insert_secret_key(&sk1, 100, false, &["alice".to_string()])
                    .unwrap()
            );
            ring.save().unwrap();
        }
        let salt1: [u8; 16] = fs::read(data_dir.secret_db_path()).unwrap()[SALT]
            .try_into()
            .unwrap();

        {
            let (mut ring, created) =
                SecretKeyring::open_or_create_rw(&data_dir, &pw, None).unwrap();
            assert!(!created);
            assert!(
                !ring
                    .insert_secret_key(&sk2, 101, false, &["bob".to_string(), "work".to_string()])
                    .unwrap()
            );
            ring.save().unwrap();
        }
        let salt2: [u8; 16] = fs::read(data_dir.secret_db_path()).unwrap()[SALT]
            .try_into()
            .unwrap();
        assert_ne!(salt1, salt2, "re-encryption must use a fresh salt");

        // Reject custom Argon2 params when keyring already exists.
        assert!(SecretKeyring::open_or_create_rw(&data_dir, &pw, Some(fast_params())).is_err());

        // Wrong passphrase fails.
        let wrong_pw = test_password(tmp.path(), "wrong");
        assert!(SecretKeyring::open_read_only(&data_dir, &wrong_pw).is_err());

        // Restore valid passphrase and verify default-first ordering + switching default.
        let pw = test_password(tmp.path(), "correct horse");
        {
            let ring = SecretKeyring::open_read_only(&data_dir, &pw).unwrap();
            assert_eq!(ring.default_identity().unwrap(), Some(sk1.identity()));
            let all = ring.load_all_secret_keys_default_first().unwrap();
            assert_eq!(all.len(), 2);
            assert_eq!(all[0].identity(), sk1.identity());
            assert_eq!(all[1].identity(), sk2.identity());
            assert_eq!(ring.resolve_nickname("work").unwrap(), Some(sk2.identity()));
            // Raw UTF-8: case-sensitive.
            assert_eq!(ring.resolve_nickname("Work").unwrap(), None);
        }

        {
            let mut ring = SecretKeyring::open_existing_rw(&data_dir, &pw).unwrap();
            ring.set_default_identity(sk2.identity()).unwrap();
            ring.save().unwrap();
        }
        {
            let ring = SecretKeyring::open_read_only(&data_dir, &pw).unwrap();
            assert_eq!(ring.default_identity().unwrap(), Some(sk2.identity()));
            let all = ring.load_all_secret_keys_default_first().unwrap();
            assert_eq!(all[0].identity(), sk2.identity());
            assert_eq!(all[1].identity(), sk1.identity());
        }
    }

    #[test]
    fn nicknames_are_unique_across_secret_and_public_identities_raw_utf8() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::from_path(tmp.path().join("data"));
        let pw = test_password(tmp.path(), "pw");

        let sk = SecretKey::from_slh_seed(&[3u8; 96]);
        let peer_id = Identity::from_bytes([9u8; 64]);

        let (mut ring, _) =
            SecretKeyring::open_or_create_rw(&data_dir, &pw, Some(fast_params())).unwrap();
        ring.insert_secret_key(&sk, 100, false, &["café".to_string()])
            .unwrap();
        // Raw UTF-8: NFD "cafe\u{301}" is distinct from NFC "café", whereas exact duplicate fails.
        assert!(ring.add_nicknames(peer_id, &["café".to_string()]).is_err());
        ring.add_nicknames(peer_id, &["cafe\u{301}".to_string(), "peer".to_string()])
            .unwrap();
        assert_eq!(ring.resolve_nickname("café").unwrap(), Some(sk.identity()));
        assert_eq!(ring.resolve_nickname("cafe\u{301}").unwrap(), Some(peer_id));
        assert_eq!(ring.remove_nickname("peer").unwrap(), peer_id);
        assert_eq!(ring.resolve_nickname("peer").unwrap(), None);
    }

    #[test]
    fn corrupt_header_kcm_or_tag_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::from_path(tmp.path().join("data"));
        let pw = test_password(tmp.path(), "pw");

        let sk = SecretKey::from_slh_seed(&[5u8; 96]);
        {
            let (mut ring, _) =
                SecretKeyring::open_or_create_rw(&data_dir, &pw, Some(fast_params())).unwrap();
            ring.insert_secret_key(&sk, 100, false, &[]).unwrap();
            ring.save().unwrap();
        }
        let orig = fs::read(data_dir.secret_db_path()).unwrap();
        for flip_pos in [0, 6, KEY_COMMITMENT.start, orig.len() - 1] {
            let mut bad = orig.clone();
            bad[flip_pos] ^= 1;
            fs::write(data_dir.secret_db_path(), &bad).unwrap();
            assert!(
                SecretKeyring::open_read_only(&data_dir, &pw).is_err(),
                "byte {flip_pos} should fail authentication"
            );
        }
    }
}

#[cfg(test)]
mod properties {
    use std::sync::LazyLock;

    use proptest::prelude::*;

    use super::*;
    use crate::properties::proptest_config;

    struct EnvelopeFixture {
        password: Passphrase,
        params: Argon2Params,
        db_bytes: Vec<u8>,
        encrypted: Vec<u8>,
    }

    fn envelope_fixture() -> &'static EnvelopeFixture {
        static FIXTURE: LazyLock<EnvelopeFixture> = LazyLock::new(|| {
            let mut conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(SECRET_SCHEMA).unwrap();
            let db_bytes = conn.serialize(MAIN_DB).unwrap().to_vec();
            let password = Passphrase::new("test-keyring-pw").unwrap();
            let params = Argon2Params::new(32_768, 2, 1).unwrap();
            let encrypted = encrypt_db_bytes(&db_bytes, &password, params, &[0x42; 16]).unwrap();
            EnvelopeFixture {
                password,
                params,
                db_bytes,
                encrypted,
            }
        });
        &FIXTURE
    }

    #[test]
    fn secret_keyring_header_params_match_bounds() {
        const MEMORY_VALS: [u32; 8] = [
            0,
            32_767,
            32_768,
            32_769,
            524_287,
            524_288,
            524_289,
            u32::MAX,
        ];
        const PASS_VALS: [u32; 8] = [0, 1, 2, 3, 7, 8, 9, u32::MAX];
        const LANE_VALS: [u32; 8] = [0, 1, 2, 15, 16, 17, 18, u32::MAX];

        let structured = (
            prop_oneof![Just(*MAGIC), any::<[u8; 7]>()],
            prop_oneof![prop::sample::select(&MEMORY_VALS[..]), any::<u32>()],
            prop_oneof![prop::sample::select(&PASS_VALS[..]), any::<u32>()],
            prop_oneof![prop::sample::select(&LANE_VALS[..]), any::<u32>()],
            prop_oneof![
                prop::sample::select(
                    &[0usize, MIN_FILE_SIZE - 1, MIN_FILE_SIZE, MIN_FILE_SIZE + 1][..]
                ),
                0usize..=(MIN_FILE_SIZE + 32),
            ],
        )
            .prop_map(|(magic, m, t, p, len)| {
                let mut buf = vec![0u8; len];
                let header = [
                    magic.as_slice(),
                    &m.to_be_bytes(),
                    &t.to_be_bytes(),
                    &p.to_be_bytes(),
                ]
                .concat();
                let n = buf.len().min(header.len());
                buf[..n].copy_from_slice(&header[..n]);
                buf
            });
        let inputs = prop_oneof![structured, prop::collection::vec(any::<u8>(), 0..=256)];

        proptest!(proptest_config(64, file!()), |(bytes in inputs)| {
            let res = parse_header_params(&bytes);
            let expected = if bytes.len() >= MIN_FILE_SIZE && &bytes[MAGIC_RANGE] == MAGIC {
                let m = u32::from_be_bytes(bytes[MEMORY_KIB].try_into().unwrap());
                let t = u32::from_be_bytes(bytes[ITERATIONS].try_into().unwrap());
                let p = u32::from_be_bytes(bytes[LANES].try_into().unwrap());
                Argon2Params::new(m, t, p).ok()
            } else {
                None
            };
            match (res, expected) {
                (Ok(got), Some(want)) => assert_eq!(
                    (got.memory_kib(), got.iterations(), got.lanes()),
                    (want.memory_kib(), want.iterations(), want.lanes())
                ),
                (Err(_), None) => {}
                (got, want) => panic!("mismatch: got={got:?}, want={want:?}"),
            }
        });
    }

    #[test]
    fn secret_keyring_envelope_rejects_any_mutation_or_truncation() {
        let f = envelope_fixture();
        let len = f.encrypted.len();
        // Mutate bytes from SALT onwards (keeping fast Argon2 params in HEADER[7..19] intact
        // so every case reaches KCM / AES-GCM authentication without running a 512 MiB KDF).
        let inputs = (
            prop_oneof![
                (SALT.start..len, 1u8..=255).prop_map(|(pos, mask)| (0u8, pos, mask)),
                (MIN_FILE_SIZE..len).prop_map(|cut| (1u8, cut, 0u8)),
                (1usize..=16, any::<u8>()).prop_map(|(extra, byte)| (2u8, extra, byte)),
            ],
            any::<bool>(),
        );

        proptest!(
            proptest_config(16, file!()),
            |(((kind, arg, byte), read_only) in inputs)| {
                let mut bad = f.encrypted.clone();
                match kind {
                    0 => bad[arg] ^= byte,
                    1 => bad.truncate(arg),
                    _ => bad.extend(std::iter::repeat_n(byte, arg)),
                }
                assert!(decrypt_to_memory(&bad, &f.password, f.params, read_only).is_err());
            }
        );
    }

    #[test]
    fn secret_keyring_corrupt_sqlite_payload_never_panics() {
        let f = envelope_fixture();
        let db_len = f.db_bytes.len();
        let mutated_db = (
            0..db_len,
            prop::collection::vec(any::<u8>(), 1..=64),
            prop_oneof![Just(None), (0..db_len).prop_map(Some)],
        )
            .prop_map(move |(start, patch, cut)| {
                let mut v = f.db_bytes.clone();
                for (i, &b) in patch.iter().enumerate() {
                    if start + i < v.len() {
                        v[start + i] ^= b;
                    }
                }
                if let Some(n) = cut {
                    v.truncate(n);
                }
                v
            });
        let inputs = (
            prop_oneof![mutated_db, prop::collection::vec(any::<u8>(), 0..=4096)],
            any::<bool>(),
        );

        proptest!(proptest_config(64, file!()), |((plain, read_only) in inputs)| {
            // Corrupt or arbitrary SQLite payloads must never panic during deserialization
            // or subsequent schema inspection.
            if let Ok(conn) = deserialize_db(&plain, read_only) {
                let _ = conn.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0));
                let _ = conn.prepare("SELECT vk FROM secret_identities");
            }
        });
    }
}
