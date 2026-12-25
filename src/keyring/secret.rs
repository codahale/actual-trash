//! Encrypted in-memory SQLite secret keyring (`secret.db.enc`, §4.3).
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

use rusqlite::{
    Connection, MAIN_DB, OptionalExtension, params,
    serialize::{Data, OwnedData},
};
use zeroize::{Zeroize, Zeroizing};

use super::{
    Argon2Params, Error, IdentityRef, KeyringDir, Nickname, Passphrase, Result,
    envelope::{
        HEADER, MAX_ENVELOPE_SIZE, MIN_ENVELOPE_SIZE, open_envelope_with_params,
        parse_envelope_header, parse_header_prefix, seal_envelope,
    },
    error::path_io_error,
    public::timestamp_to_i64,
};
use crate::{
    Identity, MAX_KEM_KEYS, SecretKey,
    keys::{KEM_SEED_SIZE, SLH_SECRET_KEY_SIZE},
};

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
    dir: KeyringDir,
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
    /// Maximum encrypted `secret.db.enc` file size in bytes (64 MiB).
    pub(super) const MAX_FILE_SIZE: usize = MAX_ENVELOPE_SIZE;

    /// Validate a secret keyring envelope's length bounds, magic/version, and
    /// Argon2id parameters without running key derivation.
    ///
    /// # Errors
    /// Returns [`Error::TooLarge`] if `bytes` exceeds [`Self::MAX_FILE_SIZE`]
    /// or [`Error::UnlockFailed`] if the envelope is truncated or has an
    /// invalid magic, version, or Argon2id parameters.
    pub(super) fn envelope_params(bytes: &[u8]) -> Result<Argon2Params> {
        parse_envelope_header(bytes)
    }

    /// Inspect `secret.db.enc`'s header and return its [`Argon2Params`] without
    /// unlocking it or allocating Argon2id memory.
    ///
    /// # Errors
    /// Returns [`Error::NotFound`] if `secret.db.enc` does not exist,
    /// [`Error::TooLarge`] if it exceeds [`Self::MAX_FILE_SIZE`], or
    /// [`Error::UnlockFailed`] if the header is invalid.
    pub(super) fn encrypted_params(dir: &KeyringDir) -> Result<Argon2Params> {
        let path = dir.secret_db_path();
        if !path.exists() {
            return Err(Error::NotFound);
        }
        let mut file = File::open(&path).map_err(|e| path_io_error(&path, e))?;
        let len = file.metadata().map_err(|e| path_io_error(&path, e))?.len();
        if len > MAX_ENVELOPE_SIZE as u64 {
            return Err(Error::TooLarge);
        }
        if len < MIN_ENVELOPE_SIZE as u64 {
            return Err(Error::UnlockFailed);
        }
        let mut header = [0u8; HEADER.end];
        file.read_exact(&mut header)
            .map_err(|_| Error::UnlockFailed)?;
        parse_header_prefix(&header)
    }

    /// Unlock `secret.db.enc` for read-only operations (shared lock).
    #[cfg(test)]
    pub(super) fn open_read_only(dir: &KeyringDir, passphrase: Passphrase) -> Result<Self> {
        Self::open_read_only_with(dir, |_| Ok::<_, Error>(passphrase))
    }

    /// Unlock `secret.db.enc` for read-only operations, reading the passphrase
    /// lazily after acquiring the shared lock and validating the header's
    /// [`Argon2Params`].
    pub(super) fn open_read_only_with<E>(
        dir: &KeyringDir,
        get_passphrase: impl FnOnce(Argon2Params) -> std::result::Result<Passphrase, E>,
    ) -> std::result::Result<Self, E>
    where
        E: From<Error>,
    {
        if !dir.secret_db_path().exists() {
            return Err(Error::NotFound.into());
        }
        let lock = acquire_lock(dir, false)?;
        Self::open_existing_locked(dir, lock, true, get_passphrase)
    }

    /// Unlock an existing `secret.db.enc` for read-write mutations (exclusive lock).
    #[cfg(test)]
    pub(super) fn open_read_write(dir: &KeyringDir, passphrase: Passphrase) -> Result<Self> {
        Self::open_read_write_with(dir, |_| Ok::<_, Error>(passphrase))
    }

    /// Unlock an existing `secret.db.enc` for read-write mutations, reading the
    /// passphrase lazily after acquiring the exclusive lock and validating the
    /// header's [`Argon2Params`].
    pub(super) fn open_read_write_with<E>(
        dir: &KeyringDir,
        get_passphrase: impl FnOnce(Argon2Params) -> std::result::Result<Passphrase, E>,
    ) -> std::result::Result<Self, E>
    where
        E: From<Error>,
    {
        if !dir.secret_db_path().exists() {
            return Err(Error::NotFound.into());
        }
        let lock = acquire_lock(dir, true)?;
        Self::open_existing_locked(dir, lock, false, get_passphrase)
    }

    /// Unlock `secret.db.enc` for read-write mutations, or create a fresh
    /// in-memory database if `secret.db.enc` does not yet exist.
    ///
    /// Returns `(keyring, created_new)`. If `custom_params` is `Some` and
    /// `secret.db.enc` already exists, returns [`Error::AlreadyExists`] so
    /// Argon2id settings are never silently ignored.
    pub(super) fn open_or_create(
        dir: &KeyringDir,
        passphrase: Passphrase,
        custom_params: Option<Argon2Params>,
    ) -> Result<(Self, bool)> {
        let passphrase = std::cell::Cell::new(Some(passphrase));
        Self::open_or_create_with(
            dir,
            custom_params,
            |_| Ok::<_, Error>(passphrase.take().unwrap()),
            |_| Ok::<_, Error>(passphrase.take().unwrap()),
        )
    }

    /// Like [`Self::open_or_create`], but reads the passphrase lazily via
    /// `on_existing` or `on_create` after acquiring the exclusive lock and
    /// checking whether `secret.db.enc` already exists.
    pub(super) fn open_or_create_with<E>(
        dir: &KeyringDir,
        custom_params: Option<Argon2Params>,
        on_existing: impl FnOnce(Argon2Params) -> std::result::Result<Passphrase, E>,
        on_create: impl FnOnce(Argon2Params) -> std::result::Result<Passphrase, E>,
    ) -> std::result::Result<(Self, bool), E>
    where
        E: From<Error>,
    {
        dir.ensure_exists()?;
        let lock = acquire_lock(dir, true)?;
        if dir.secret_db_path().exists() {
            if custom_params.is_some() {
                return Err(Error::AlreadyExists.into());
            }
            let ring = Self::open_existing_locked(dir, lock, false, on_existing)?;
            Ok((ring, false))
        } else {
            let params = custom_params.unwrap_or_default();
            let passphrase = on_create(params)?;
            let conn = Connection::open_in_memory().map_err(Error::from)?;
            conn.pragma_update(None, "foreign_keys", "ON")
                .map_err(Error::from)?;
            conn.execute_batch(SECRET_SCHEMA).map_err(Error::from)?;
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

    fn open_existing_locked<E>(
        dir: &KeyringDir,
        lock: File,
        read_only: bool,
        get_passphrase: impl FnOnce(Argon2Params) -> std::result::Result<Passphrase, E>,
    ) -> std::result::Result<Self, E>
    where
        E: From<Error>,
    {
        let ciphertext = read_secret_file(&dir.secret_db_path())?;
        let params = Self::envelope_params(&ciphertext)?;
        let passphrase = get_passphrase(params)?;
        let conn = decrypt_to_memory(&ciphertext, &passphrase, params, read_only)?;
        if !read_only {
            conn.pragma_update(None, "foreign_keys", "ON")
                .map_err(Error::from)?;
            conn.execute_batch(SECRET_SCHEMA).map_err(Error::from)?;
        }
        Ok(Self {
            dir: dir.clone(),
            _lock: lock,
            conn,
            params,
            passphrase,
            read_only,
        })
    }

    /// Return the Argon2id parameters protecting this secret keyring.
    pub(super) fn params(&self) -> Argon2Params {
        self.params
    }

    pub(super) fn check_writable(&self) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }

    pub(super) fn check_nicknames_available(&self, nicknames: &[Nickname]) -> Result<()> {
        check_unique_nicknames(nicknames)?;
        for nick in nicknames {
            if self.resolve_nickname(nick)?.is_some() {
                return Err(Error::NicknameInUse(nick.as_str().to_owned()));
            }
        }
        Ok(())
    }

    /// Serialize the in-memory SQLite database, re-encrypt it with a fresh salt,
    /// and atomically replace `secret.db.enc`.
    pub(super) fn save(&mut self) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let sealed = match self.conn.serialize(MAIN_DB)? {
            Data::Owned(owned) => {
                let data = ZeroizingOwnedData(owned);
                seal_envelope(&data.0, &self.passphrase, self.params)?
            }
            Data::Shared(shared) => seal_envelope(&shared, &self.passphrase, self.params)?,
        };
        write_atomic_private(&self.dir, &sealed)?;
        Ok(())
    }

    /// Insert a newly generated [`SecretKey`], optional nicknames, and default
    /// flag into `secret.db.enc`. Returns `true` if the identity is now the default.
    pub(super) fn insert_secret_key(
        &mut self,
        sk: &SecretKey,
        now: u64,
        set_default: bool,
        nicknames: &[Nickname],
    ) -> Result<bool> {
        check_unique_nicknames(nicknames)?;
        let id = sk.identity();
        let vk = id.as_bytes().as_slice();
        let now_i64 = timestamp_to_i64(now)?;

        let tx = self.conn.transaction()?;
        for nick in nicknames {
            if tx
                .query_row(
                    "SELECT 1 FROM nicknames WHERE nickname = ?1",
                    [nick.as_str()],
                    |_| Ok(()),
                )
                .optional()?
                .is_some()
            {
                return Err(Error::NicknameInUse(nick.as_str().to_owned()));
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
                params![nick.as_str(), vk],
            )?;
        }

        tx.commit()?;
        Ok(make_default)
    }

    /// Return the default secret identity (`is_default = 1`), if any.
    pub(super) fn default_identity(&self) -> Result<Option<Identity>> {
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
                    .map_err(|_| Error::Corrupt("invalid identity length"))?;
                Ok(Identity::from_bytes(arr))
            })
            .transpose()
    }

    /// Set `id` as the default secret identity (`is_default = 1`).
    pub(super) fn set_default_identity(&mut self, id: Identity) -> Result<()> {
        if !self.contains_secret_identity(id)? {
            return Err(Error::MissingSecretKey(id));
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
    pub(super) fn contains_secret_identity(&self, id: Identity) -> Result<bool> {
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
    pub(super) fn load_secret_key(&self, id: Identity) -> Result<SecretKey> {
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
            return Err(Error::MissingSecretKey(id));
        };
        let sk_vec = Zeroizing::new(sk_vec);
        let sk_arr = Zeroizing::new(
            <[u8; SLH_SECRET_KEY_SIZE]>::try_from(sk_vec.as_slice())
                .map_err(|_| Error::Corrupt("invalid signing key length"))?,
        );

        let kem_count: usize = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM secret_kem_keys WHERE vk = ?1",
                [vk],
                |row| row.get::<_, i64>(0),
            )?
            .try_into()
            .map_err(|_| Error::Corrupt("invalid KEM key count"))?;
        if kem_count > MAX_KEM_KEYS {
            return Err(Error::Corrupt("too many KEM keys"));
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
            if seed_vec.len() != KEM_SEED_SIZE {
                return Err(Error::Corrupt("invalid KEM seed length"));
            }
            let nb = u64::try_from(nb).map_err(|_| Error::Corrupt("negative timestamp"))?;
            let na = u64::try_from(na).map_err(|_| Error::Corrupt("negative timestamp"))?;
            records.push(([0u8; KEM_SEED_SIZE], nb, na));
            records.last_mut().unwrap().0.copy_from_slice(&seed_vec);
        }

        let key = SecretKey::from_trusted_parts(&sk_arr, &records)
            .map_err(|_| Error::Corrupt("invalid secret key record"))?;
        if key.identity() != id {
            return Err(Error::Corrupt("secret key does not match identity"));
        }
        Ok(key)
    }

    /// Return all secret identities, ordered with `is_default = 1` first, then
    /// by creation order and `vk`, without loading any secret key material.
    pub(super) fn secret_identities(&self) -> Result<Vec<Identity>> {
        let mut stmt = self.conn.prepare(
            "SELECT vk FROM secret_identities ORDER BY is_default DESC, created_at ASC, vk ASC",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            let bytes = row?;
            let arr: [u8; Identity::SIZE] = bytes
                .try_into()
                .map_err(|_| Error::Corrupt("invalid identity length"))?;
            ids.push(Identity::from_bytes(arr));
        }
        Ok(ids)
    }

    /// Load all secret keys, ordered with `is_default = 1` first, then by
    /// creation order and `vk`.
    pub(super) fn load_all_secret_keys_default_first(&self) -> Result<Vec<SecretKey>> {
        let ids = self.secret_identities()?;
        let mut keys = Vec::with_capacity(ids.len());
        for id in ids {
            keys.push(self.load_secret_key(id)?);
        }
        Ok(keys)
    }

    /// Resolve a validated [`Nickname`] to its [`Identity`].
    pub(super) fn resolve_nickname(&self, nickname: &Nickname) -> Result<Option<Identity>> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT vk FROM nicknames WHERE nickname = ?1",
                [nickname.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        bytes
            .map(|b| {
                let arr: [u8; Identity::SIZE] = b
                    .try_into()
                    .map_err(|_| Error::Corrupt("invalid identity length"))?;
                Ok(Identity::from_bytes(arr))
            })
            .transpose()
    }

    /// Resolve a parsed [`IdentityRef`] (128-character hex `vk` or [`Nickname`]).
    pub(super) fn resolve_identity_ref(&self, reference: &IdentityRef) -> Result<Identity> {
        match reference {
            IdentityRef::Hex(id) => Ok(*id),
            IdentityRef::Nickname(nick) => self
                .resolve_nickname(nick)?
                .ok_or_else(|| Error::UnknownNickname(nick.as_str().to_owned())),
        }
    }

    /// Return all nicknames bound to `id`, sorted by raw UTF-8 bytes.
    pub(super) fn nicknames_for(&self, id: Identity) -> Result<Vec<Nickname>> {
        let mut stmt = self
            .conn
            .prepare("SELECT nickname FROM nicknames WHERE vk = ?1 ORDER BY nickname ASC")?;
        let rows = stmt.query_map([id.as_bytes().as_slice()], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let nick = Nickname::new(row?).map_err(|_| Error::Corrupt("invalid nickname"))?;
            out.push(nick);
        }
        Ok(out)
    }

    /// Return all `(nickname, vk)` entries sorted by raw UTF-8 nickname bytes.
    pub(super) fn all_nicknames(&self) -> Result<Vec<(Nickname, Identity)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT nickname, vk FROM nicknames ORDER BY nickname ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (nick, bytes) = row?;
            let nick = Nickname::new(nick).map_err(|_| Error::Corrupt("invalid nickname"))?;
            let arr: [u8; Identity::SIZE] = bytes
                .try_into()
                .map_err(|_| Error::Corrupt("invalid identity length"))?;
            out.push((nick, Identity::from_bytes(arr)));
        }
        Ok(out)
    }

    /// Bind one or more unique nicknames to `id`. Fails atomically if any
    /// nickname is duplicated in the batch or already in use.
    pub(super) fn add_nicknames(&mut self, id: Identity, nicknames: &[Nickname]) -> Result<()> {
        check_unique_nicknames(nicknames)?;
        if nicknames.is_empty() {
            return Ok(());
        }
        let vk = id.as_bytes().as_slice();
        let tx = self.conn.transaction()?;
        for nick in nicknames {
            if tx
                .query_row(
                    "SELECT 1 FROM nicknames WHERE nickname = ?1",
                    [nick.as_str()],
                    |_| Ok(()),
                )
                .optional()?
                .is_some()
            {
                return Err(Error::NicknameInUse(nick.as_str().to_owned()));
            }
            tx.execute(
                "INSERT INTO nicknames (nickname, vk) VALUES (?1, ?2)",
                params![nick.as_str(), vk],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Remove a nickname, returning the [`Identity`] it belonged to.
    pub(super) fn remove_nickname(&mut self, nickname: &Nickname) -> Result<Identity> {
        let tx = self.conn.transaction()?;
        let bytes: Option<Vec<u8>> = tx
            .query_row(
                "SELECT vk FROM nicknames WHERE nickname = ?1",
                [nickname.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        let Some(bytes) = bytes else {
            return Err(Error::UnknownNickname(nickname.as_str().to_owned()));
        };
        let arr: [u8; Identity::SIZE] = bytes
            .try_into()
            .map_err(|_| Error::Corrupt("invalid identity length"))?;
        tx.execute(
            "DELETE FROM nicknames WHERE nickname = ?1",
            [nickname.as_str()],
        )?;
        tx.commit()?;
        Ok(Identity::from_bytes(arr))
    }
}

fn check_unique_nicknames(nicknames: &[Nickname]) -> Result<()> {
    let mut seen = HashSet::with_capacity(nicknames.len());
    for nick in nicknames {
        if !seen.insert(nick.as_str()) {
            return Err(Error::DuplicateNickname(nick.as_str().to_owned()));
        }
    }
    Ok(())
}

fn acquire_lock(dir: &KeyringDir, exclusive: bool) -> Result<File> {
    let lock_path = dir.secret_lock_path();
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&lock_path)
        .map_err(|e| path_io_error(&lock_path, e))?;
    if exclusive {
        file.lock().map_err(|e| path_io_error(&lock_path, e))?;
    } else {
        file.lock_shared()
            .map_err(|e| path_io_error(&lock_path, e))?;
    }
    Ok(file)
}

fn read_secret_file(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::metadata(path).map_err(|e| path_io_error(path, e))?;
    if meta.len() > MAX_ENVELOPE_SIZE as u64 {
        return Err(Error::TooLarge);
    }
    let bytes = fs::read(path).map_err(|e| path_io_error(path, e))?;
    if bytes.len() > MAX_ENVELOPE_SIZE {
        return Err(Error::TooLarge);
    }
    if bytes.len() < MIN_ENVELOPE_SIZE {
        return Err(Error::UnlockFailed);
    }
    Ok(bytes)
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
    let plain = open_envelope_with_params(ciphertext, passphrase, params)?;
    deserialize_db(&plain, read_only)
}

fn write_atomic_private(dir: &KeyringDir, data: &[u8]) -> Result<()> {
    let target = dir.secret_db_path();
    let mut tmp = tempfile::Builder::new()
        .prefix(".secret.db.enc.")
        .tempfile_in(dir.path())
        .map_err(|e| path_io_error(dir.path(), e))?;
    tmp.as_file_mut()
        .write_all(data)
        .map_err(|e| path_io_error(&target, e))?;
    tmp.as_file()
        .sync_data()
        .map_err(|e| path_io_error(&target, e))?;
    tmp.persist(&target)
        .map_err(|e| path_io_error(&target, e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyring::envelope::{KEY_COMMITMENT, SALT};

    fn fast_params() -> Argon2Params {
        Argon2Params::new(32_768, 2, 1).unwrap()
    }

    #[test]
    fn secret_keyring_round_trip_default_ordering_and_fresh_salts() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = KeyringDir::new(tmp.path().join("data")).unwrap();

        let mut sk1 = SecretKey::from_slh_seed(&[1u8; 96]);
        sk1.add_kem_seed(&[11u8; 64], 100, 200).unwrap();
        let mut sk2 = SecretKey::from_slh_seed(&[2u8; 96]);
        sk2.add_kem_seed(&[22u8; 64], 100, 200).unwrap();

        assert!(matches!(
            SecretKeyring::encrypted_params(&data_dir),
            Err(Error::NotFound)
        ));

        {
            let pw = Passphrase::new("correct horse").unwrap();
            let (mut ring, created) =
                SecretKeyring::open_or_create(&data_dir, pw, Some(fast_params())).unwrap();
            assert!(created);
            assert_eq!(ring.params(), fast_params());
            assert!(
                ring.insert_secret_key(&sk1, 100, false, &[Nickname::new("alice").unwrap()])
                    .unwrap()
            );
            ring.save().unwrap();
        }
        assert_eq!(
            SecretKeyring::encrypted_params(&data_dir).unwrap(),
            fast_params()
        );
        let salt1: [u8; 16] = fs::read(data_dir.secret_db_path()).unwrap()[SALT]
            .try_into()
            .unwrap();

        {
            let pw = Passphrase::new("correct horse").unwrap();
            let (mut ring, created) = SecretKeyring::open_or_create(&data_dir, pw, None).unwrap();
            assert!(!created);
            assert!(
                !ring
                    .insert_secret_key(
                        &sk2,
                        101,
                        false,
                        &[
                            Nickname::new("bob").unwrap(),
                            Nickname::new("work").unwrap()
                        ]
                    )
                    .unwrap()
            );
            ring.save().unwrap();
        }
        let salt2: [u8; 16] = fs::read(data_dir.secret_db_path()).unwrap()[SALT]
            .try_into()
            .unwrap();
        assert_ne!(salt1, salt2, "re-encryption must use a fresh salt");

        // Reject custom Argon2 params when keyring already exists.
        assert!(matches!(
            SecretKeyring::open_or_create(
                &data_dir,
                Passphrase::new("correct horse").unwrap(),
                Some(fast_params()),
            ),
            Err(Error::AlreadyExists)
        ));

        // Wrong passphrase fails.
        assert!(matches!(
            SecretKeyring::open_read_only(&data_dir, Passphrase::new("wrong").unwrap()),
            Err(Error::UnlockFailed)
        ));

        // Raw UTF-8: NFD does not match NFC.
        {
            let nfc_dir = KeyringDir::new(tmp.path().join("nfc")).unwrap();
            let (mut ring, _) = SecretKeyring::open_or_create(
                &nfc_dir,
                Passphrase::new("café").unwrap(),
                Some(fast_params()),
            )
            .unwrap();
            ring.save().unwrap();
            drop(ring);
            assert!(matches!(
                SecretKeyring::open_read_only(&nfc_dir, Passphrase::new("cafe\u{301}").unwrap()),
                Err(Error::UnlockFailed)
            ));
        }

        // Verify default-first ordering and switching default.
        {
            let ring =
                SecretKeyring::open_read_only(&data_dir, Passphrase::new("correct horse").unwrap())
                    .unwrap();
            assert_eq!(ring.default_identity().unwrap(), Some(sk1.identity()));
            assert_eq!(
                ring.secret_identities().unwrap(),
                vec![sk1.identity(), sk2.identity()]
            );
            let all = ring.load_all_secret_keys_default_first().unwrap();
            assert_eq!(all.len(), 2);
            assert_eq!(all[0].identity(), sk1.identity());
            assert_eq!(all[1].identity(), sk2.identity());
            assert_eq!(
                ring.resolve_nickname(&Nickname::new("work").unwrap())
                    .unwrap(),
                Some(sk2.identity())
            );
            // Raw UTF-8: case-sensitive.
            assert_eq!(
                ring.resolve_nickname(&Nickname::new("Work").unwrap())
                    .unwrap(),
                None
            );
        }

        {
            let mut ring = SecretKeyring::open_read_write(
                &data_dir,
                Passphrase::new("correct horse").unwrap(),
            )
            .unwrap();
            ring.set_default_identity(sk2.identity()).unwrap();
            ring.save().unwrap();
        }
        {
            let ring =
                SecretKeyring::open_read_only(&data_dir, Passphrase::new("correct horse").unwrap())
                    .unwrap();
            assert_eq!(ring.default_identity().unwrap(), Some(sk2.identity()));
            assert_eq!(
                ring.secret_identities().unwrap(),
                vec![sk2.identity(), sk1.identity()]
            );
            let all = ring.load_all_secret_keys_default_first().unwrap();
            assert_eq!(all[0].identity(), sk2.identity());
            assert_eq!(all[1].identity(), sk1.identity());
        }
    }

    #[test]
    fn nicknames_are_unique_across_secret_and_public_identities_raw_utf8() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = KeyringDir::new(tmp.path().join("data")).unwrap();

        let sk = SecretKey::from_slh_seed(&[3u8; 96]);
        let peer_id = Identity::from_bytes([9u8; 64]);

        let (mut ring, _) = SecretKeyring::open_or_create(
            &data_dir,
            Passphrase::new("pw").unwrap(),
            Some(fast_params()),
        )
        .unwrap();
        let nfc = Nickname::new("café").unwrap();
        let nfd = Nickname::new("cafe\u{301}").unwrap();
        let peer = Nickname::new("peer").unwrap();

        ring.insert_secret_key(&sk, 100, false, std::slice::from_ref(&nfc))
            .unwrap();
        // Raw UTF-8: NFD "cafe\u{301}" is distinct from NFC "café", whereas exact duplicate fails.
        assert!(matches!(
            ring.add_nicknames(peer_id, std::slice::from_ref(&nfc)),
            Err(Error::NicknameInUse(_))
        ));
        ring.add_nicknames(peer_id, &[nfd.clone(), peer.clone()])
            .unwrap();
        assert_eq!(ring.resolve_nickname(&nfc).unwrap(), Some(sk.identity()));
        assert_eq!(ring.resolve_nickname(&nfd).unwrap(), Some(peer_id));
        assert_eq!(ring.remove_nickname(&peer).unwrap(), peer_id);
        assert_eq!(ring.resolve_nickname(&peer).unwrap(), None);
    }

    #[test]
    fn corrupt_header_kcm_or_tag_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = KeyringDir::new(tmp.path().join("data")).unwrap();

        let sk = SecretKey::from_slh_seed(&[5u8; 96]);
        {
            let (mut ring, _) = SecretKeyring::open_or_create(
                &data_dir,
                Passphrase::new("pw").unwrap(),
                Some(fast_params()),
            )
            .unwrap();
            ring.insert_secret_key(&sk, 100, false, &[]).unwrap();
            ring.save().unwrap();
        }
        let orig = fs::read(data_dir.secret_db_path()).unwrap();
        for flip_pos in [0, 6, KEY_COMMITMENT.start, orig.len() - 1] {
            let mut bad = orig.clone();
            bad[flip_pos] ^= 1;
            fs::write(data_dir.secret_db_path(), &bad).unwrap();
            assert!(
                matches!(
                    SecretKeyring::open_read_only(&data_dir, Passphrase::new("pw").unwrap()),
                    Err(Error::UnlockFailed)
                ),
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
    use crate::{
        keyring::envelope::{
            ENVELOPE_MAGIC, ITERATIONS, LANES, MAGIC_RANGE, MEMORY_KIB, SALT,
            seal_envelope_with_salt,
        },
        proptest_config,
    };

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
            let encrypted =
                seal_envelope_with_salt(&db_bytes, &password, params, &[0x42; 16]).unwrap();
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
            prop_oneof![Just(*ENVELOPE_MAGIC), any::<[u8; 7]>()],
            prop_oneof![prop::sample::select(&MEMORY_VALS[..]), any::<u32>()],
            prop_oneof![prop::sample::select(&PASS_VALS[..]), any::<u32>()],
            prop_oneof![prop::sample::select(&LANE_VALS[..]), any::<u32>()],
            prop_oneof![
                prop::sample::select(
                    &[
                        0usize,
                        MIN_ENVELOPE_SIZE - 1,
                        MIN_ENVELOPE_SIZE,
                        MIN_ENVELOPE_SIZE + 1,
                    ][..]
                ),
                0usize..=(MIN_ENVELOPE_SIZE + 32),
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
            let res = SecretKeyring::envelope_params(&bytes);
            let expected = if bytes.len() >= MIN_ENVELOPE_SIZE && &bytes[MAGIC_RANGE] == ENVELOPE_MAGIC {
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
                (MIN_ENVELOPE_SIZE..len).prop_map(|cut| (1u8, cut, 0u8)),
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
