//! Single-file encrypted keyring (`Keyring` locked → `UnlockedKeyring` unlocked).
use std::{
    collections::HashSet,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use super::{
    Argon2Params, Error, IdentityRef, ImportStats, Nickname, Passphrase, Result,
    codec::{self, KeyringState, PeerIdentityRecord, PeerKemRecord, SecretIdentityRecord},
    envelope::{
        HEADER, MAX_ENVELOPE_SIZE, MIN_ENVELOPE_SIZE, open_envelope_with_params,
        parse_envelope_header, parse_header_prefix, seal_envelope,
    },
    error::path_io_error,
};
use crate::{Identity, PublicKeySet, Recipient, SecretKey};

/// A locked encrypted keyring bound to a single file path.
///
/// Constructing a [`Keyring`] validates the path without touching disk or
/// acquiring locks. Call [`Self::unlock_read_only`], [`Self::unlock_read_write`],
/// or [`Self::unlock_or_create`] (or their `*_with` lazy-passphrase variants)
/// to transition into an [`UnlockedKeyring`].
pub struct Keyring {
    path: PathBuf,
}

impl Keyring {
    /// Maximum encrypted keyring file size in bytes (64 MiB).
    pub const MAX_FILE_SIZE: usize = MAX_ENVELOPE_SIZE;

    /// Instantiate a locked keyring at `path` without creating files or
    /// acquiring locks.
    ///
    /// # Errors
    /// Returns [`Error::InvalidPath`] if `path` is empty or does not name a
    /// file (for example, ends with a directory separator).
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if !has_file_name(&path) {
            return Err(Error::InvalidPath("keyring path must name a file"));
        }
        Ok(Self { path })
    }

    /// Return the keyring file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return `true` if the keyring file currently exists on disk.
    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Validate a keyring envelope's length bounds, magic/version, and
    /// Argon2id parameters, returning its [`Argon2Params`] without allocating
    /// Argon2id memory.
    ///
    /// # Errors
    /// Returns [`Error::TooLarge`] if `bytes` exceeds [`Self::MAX_FILE_SIZE`],
    /// or [`Error::UnlockFailed`] if the envelope is truncated or has an
    /// invalid magic, version, or Argon2id parameters.
    pub fn envelope_params(bytes: &[u8]) -> Result<Argon2Params> {
        parse_envelope_header(bytes)
    }

    /// Validate an unencrypted keyring payload directly (useful for fuzzing
    /// and testing).
    #[doc(hidden)]
    pub fn validate_payload_bytes(bytes: &[u8]) -> Result<()> {
        codec::decode(bytes).map(|_| ())
    }

    /// Inspect this keyring file's header and return its [`Argon2Params`]
    /// without unlocking it or allocating Argon2id memory.
    ///
    /// # Errors
    /// Returns [`Error::NotFound`] if the keyring file does not exist yet,
    /// [`Error::TooLarge`] if it exceeds [`Self::MAX_FILE_SIZE`], or
    /// [`Error::UnlockFailed`] if the header is invalid.
    pub fn encrypted_params(&self) -> Result<Argon2Params> {
        let mut file = match File::open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Error::NotFound),
            Err(e) => return Err(path_io_error(&self.path, e)),
        };
        let meta = file.metadata().map_err(|e| path_io_error(&self.path, e))?;
        if meta.is_dir() {
            return Err(path_io_error(
                &self.path,
                std::io::ErrorKind::IsADirectory.into(),
            ));
        }
        let len = meta.len();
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

    /// Unlock the keyring for read-only operations.
    ///
    /// Because writers replace the keyring atomically via rename, read-only
    /// unlocks require no lockfile and work on read-only filesystems.
    pub fn unlock_read_only(self, passphrase: Passphrase) -> Result<UnlockedKeyring> {
        self.unlock_read_only_with(|_| Ok::<_, Error>(passphrase))
    }

    /// Unlock the keyring for read-only operations, reading the passphrase
    /// lazily after validating the file's [`Argon2Params`] header.
    pub fn unlock_read_only_with<E>(
        self,
        get_passphrase: impl FnOnce(Argon2Params) -> std::result::Result<Passphrase, E>,
    ) -> std::result::Result<UnlockedKeyring, E>
    where
        E: From<Error>,
    {
        open_existing(self.path, None, get_passphrase)
    }

    /// Unlock an existing keyring for read-write mutations (exclusive writer lock).
    pub fn unlock_read_write(self, passphrase: Passphrase) -> Result<UnlockedKeyring> {
        self.unlock_read_write_with(|_| Ok::<_, Error>(passphrase))
    }

    /// Unlock an existing keyring for read-write mutations, reading the
    /// passphrase lazily after acquiring the exclusive writer lock and
    /// validating the header's [`Argon2Params`].
    pub fn unlock_read_write_with<E>(
        self,
        get_passphrase: impl FnOnce(Argon2Params) -> std::result::Result<Passphrase, E>,
    ) -> std::result::Result<UnlockedKeyring, E>
    where
        E: From<Error>,
    {
        if !self.path.exists() {
            return Err(Error::NotFound.into());
        }
        let lock = acquire_exclusive_lock(&self.path)?;
        open_existing(self.path, Some(lock), get_passphrase)
    }

    /// Open an existing keyring for read-write mutations, or initialize a new
    /// empty keyring in memory (written atomically on the first mutation).
    ///
    /// Returns `(unlocked, created)`. `custom_params` is only allowed when
    /// creating a new keyring; passing `Some(_)` when the keyring file already
    /// exists returns [`Error::AlreadyExists`].
    pub fn unlock_or_create(
        self,
        passphrase: Passphrase,
        custom_params: Option<Argon2Params>,
    ) -> Result<(UnlockedKeyring, bool)> {
        let cell = std::cell::Cell::new(Some(passphrase));
        self.unlock_or_create_with(
            custom_params,
            |_| Ok::<_, Error>(cell.take().expect("passphrase consumed once")),
            |_| Ok::<_, Error>(cell.take().expect("passphrase consumed once")),
        )
    }

    /// Like [`Self::unlock_or_create`], but invokes `get_existing_passphrase`
    /// when opening an existing keyring or `get_new_passphrase` when creating
    /// a new one, after acquiring the exclusive lock and checking
    /// `custom_params`.
    pub fn unlock_or_create_with<E>(
        self,
        custom_params: Option<Argon2Params>,
        get_existing_passphrase: impl FnOnce(Argon2Params) -> std::result::Result<Passphrase, E>,
        get_new_passphrase: impl FnOnce(Argon2Params) -> std::result::Result<Passphrase, E>,
    ) -> std::result::Result<(UnlockedKeyring, bool), E>
    where
        E: From<Error>,
    {
        ensure_parent_dir_exists(&self.path)?;
        let lock = acquire_exclusive_lock(&self.path)?;
        if self.path.exists() {
            if custom_params.is_some() {
                return Err(Error::AlreadyExists.into());
            }
            let ring = open_existing(self.path, Some(lock), get_existing_passphrase)?;
            Ok((ring, false))
        } else {
            let params = custom_params.unwrap_or_default();
            let passphrase = get_new_passphrase(params)?;
            Ok((
                UnlockedKeyring {
                    path: self.path,
                    _lock: Some(lock),
                    state: KeyringState::default(),
                    params,
                    passphrase,
                },
                true,
            ))
        }
    }
}

/// An unlocked local keyring holding decrypted secret keys, imported peer
/// keys, and nicknames in memory.
///
/// Every mutating method validates preconditions, encrypts and atomically
/// persists the updated keyring file before committing changes to in-memory
/// state, and returns [`Error::ReadOnly`] if unlocked via
/// [`Keyring::unlock_read_only`].
///
/// Dropping an [`UnlockedKeyring`] (or calling [`Self::lock`]) zeroizes all
/// in-memory secret key material (in both read-only and read-write modes) and
/// releases any writer lock.
pub struct UnlockedKeyring {
    path: PathBuf,
    _lock: Option<File>,
    state: KeyringState,
    params: Argon2Params,
    passphrase: Passphrase,
}

impl UnlockedKeyring {
    /// Return the keyring file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the [`Argon2Params`] configured for this keyring.
    pub fn argon2_params(&self) -> Argon2Params {
        self.params
    }

    /// Return `true` if this keyring was unlocked read-only.
    pub fn is_read_only(&self) -> bool {
        self._lock.is_none()
    }

    /// Lock this keyring, dropping and zeroizing all decrypted secret material
    /// and releasing any writer lock, and return the locked [`Keyring`].
    pub fn lock(self) -> Keyring {
        let Self { path, .. } = self;
        Keyring { path }
    }

    fn check_writable(&self) -> Result<()> {
        if self.is_read_only() {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }

    fn check_nicknames_available(&self, nicknames: &[Nickname]) -> Result<()> {
        let mut seen = HashSet::with_capacity(nicknames.len());
        for nick in nicknames {
            if !seen.insert(nick.as_str()) {
                return Err(Error::DuplicateNickname(nick.as_str().to_owned()));
            }
            if self.resolve_nickname(nick).is_some() {
                return Err(Error::NicknameInUse(nick.as_str().to_owned()));
            }
        }
        Ok(())
    }

    fn commit(&mut self, mut next: KeyringState) -> Result<()> {
        self.check_writable()?;
        next.nicknames
            .sort_by(|(a, _), (b, _)| a.as_str().cmp(b.as_str()));
        let plain = codec::encode(&next)?;
        let sealed = seal_envelope(&plain, &self.passphrase, self.params)?;
        write_atomic_private(&self.path, &sealed)?;
        self.state = next;
        Ok(())
    }

    /// Generate a fresh [`SecretKey`] with an initial timed `ML-KEM-1024` key
    /// valid for `[now, not_after)`, store it in the keyring, and persist
    /// atomically.
    ///
    /// Writability and nickname availability are verified before generating
    /// key material.
    pub fn generate_identity(
        &mut self,
        now: u64,
        not_after: u64,
        set_default: bool,
        nicknames: &[Nickname],
    ) -> Result<SecretKey> {
        self.check_writable()?;
        self.check_nicknames_available(nicknames)?;
        let key = SecretKey::generate(now, not_after)?;
        self.insert_secret_key(&key, now, set_default, nicknames)?;
        Ok(key)
    }

    /// Store a caller-supplied [`SecretKey`] and persist atomically. Returns
    /// `true` if the identity is now the default.
    ///
    /// # Errors
    /// Returns [`Error::IdentityAlreadyExists`] if `key.identity()` is already
    /// stored as a secret identity.
    pub fn insert_secret_key(
        &mut self,
        key: &SecretKey,
        now: u64,
        set_default: bool,
        nicknames: &[Nickname],
    ) -> Result<bool> {
        self.check_writable()?;
        self.check_nicknames_available(nicknames)?;
        let id = key.identity();
        if self.state.secrets.iter().any(|s| s.identity == id) {
            return Err(Error::IdentityAlreadyExists(id));
        }
        let mut next = self.state.clone();
        // If this identity was previously imported as a public peer, upgrade it cleanly.
        next.peers.retain(|p| p.identity != id);
        next.secrets
            .push(SecretIdentityRecord::from_secret_key(key, now));
        let make_default = set_default || next.default_identity.is_none();
        if make_default {
            next.default_identity = Some(id);
        }
        for nick in nicknames {
            next.nicknames.push((nick.clone(), id));
        }
        self.commit(next)?;
        Ok(make_default)
    }

    /// Import a verified [`PublicKeySet`], merging any additional KEM keys and
    /// updating validity windows for existing encapsulation keys, optionally
    /// binding unique `nicknames`, and persist atomically.
    pub fn import_public_key_set(
        &mut self,
        set: &PublicKeySet,
        now: u64,
        nicknames: &[Nickname],
    ) -> Result<ImportStats> {
        self.check_writable()?;
        self.check_nicknames_available(nicknames)?;
        let id = set.identity();
        let mut next = self.state.clone();

        let stats = if let Some(secret) = next.secrets.iter().find(|s| s.identity == id) {
            ImportStats {
                identity: id,
                is_new_identity: false,
                kem_keys_added: 0,
                kem_keys_updated: 0,
                total_kem_keys: secret.kem_keys.len(),
            }
        } else if let Some(peer) = next.peers.iter_mut().find(|p| p.identity == id) {
            let mut kem_keys_added = 0usize;
            let mut kem_keys_updated = 0usize;
            for kem in set.kem_keys() {
                let ek = kem.encapsulation_key_bytes();
                let nb = kem.not_before();
                let na = kem.not_after();
                match peer
                    .kem_keys
                    .binary_search_by(|k| k.recipient.encapsulation_key_bytes().cmp(ek))
                {
                    Ok(idx) => {
                        let entry = &mut peer.kem_keys[idx];
                        if entry.not_before != nb || entry.not_after != na {
                            entry.not_before = nb;
                            entry.not_after = na;
                            kem_keys_updated += 1;
                        }
                    }
                    Err(idx) => {
                        peer.kem_keys.insert(
                            idx,
                            PeerKemRecord {
                                recipient: kem.recipient(),
                                not_before: nb,
                                not_after: na,
                            },
                        );
                        kem_keys_added += 1;
                    }
                }
            }
            ImportStats {
                identity: id,
                is_new_identity: false,
                kem_keys_added,
                kem_keys_updated,
                total_kem_keys: peer.kem_keys.len(),
            }
        } else {
            let kem_keys: Vec<PeerKemRecord> = set
                .kem_keys()
                .iter()
                .map(|kem| PeerKemRecord {
                    recipient: kem.recipient(),
                    not_before: kem.not_before(),
                    not_after: kem.not_after(),
                })
                .collect();
            let count = kem_keys.len();
            next.peers.push(PeerIdentityRecord {
                identity: id,
                created_at: now,
                kem_keys,
            });
            ImportStats {
                identity: id,
                is_new_identity: true,
                kem_keys_added: count,
                kem_keys_updated: 0,
                total_kem_keys: count,
            }
        };

        for nick in nicknames {
            next.nicknames.push((nick.clone(), id));
        }
        self.commit(next)?;
        Ok(stats)
    }

    /// Return the default secret identity, if any.
    pub fn default_identity(&self) -> Option<Identity> {
        self.state.default_identity
    }

    /// Set the default secret identity and persist atomically. Returns the
    /// resolved [`Identity`].
    pub fn set_default_identity(&mut self, target: &IdentityRef) -> Result<Identity> {
        self.check_writable()?;
        let id = self.resolve_identity_ref(target)?;
        if !self.state.secrets.iter().any(|s| s.identity == id) {
            return Err(Error::MissingSecretKey(id));
        }
        let mut next = self.state.clone();
        next.default_identity = Some(id);
        self.commit(next)?;
        Ok(id)
    }

    /// Return all secret identities, ordered with the default identity first,
    /// then by creation timestamp and identity bytes, without loading secret
    /// key material.
    pub fn secret_identities(&self) -> Vec<Identity> {
        let mut refs: Vec<&SecretIdentityRecord> = self.state.secrets.iter().collect();
        refs.sort_by(|a, b| {
            let a_def = self.state.default_identity == Some(a.identity);
            let b_def = self.state.default_identity == Some(b.identity);
            b_def
                .cmp(&a_def)
                .then_with(|| a.created_at.cmp(&b.created_at))
                .then_with(|| a.identity.as_bytes().cmp(b.identity.as_bytes()))
        });
        refs.into_iter().map(|r| r.identity).collect()
    }

    /// Return all imported peer identities in deterministic order.
    pub fn peer_identities(&self) -> Vec<Identity> {
        let mut refs: Vec<&PeerIdentityRecord> = self.state.peers.iter().collect();
        refs.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.identity.as_bytes().cmp(b.identity.as_bytes()))
        });
        refs.into_iter().map(|r| r.identity).collect()
    }

    /// Load a single [`SecretKey`] by [`Identity`].
    pub fn load_secret_key(&self, id: Identity) -> Result<SecretKey> {
        let rec = self
            .state
            .secrets
            .iter()
            .find(|s| s.identity == id)
            .ok_or(Error::MissingSecretKey(id))?;
        rec.to_secret_key()
    }

    /// Resolve and load the acting [`SecretKey`] for `explicit`, or the
    /// default secret identity when `explicit` is `None`.
    ///
    /// Returns `Ok(None)` only when `explicit` is `None` and no default secret
    /// identity is set.
    pub fn load_acting_secret_key(
        &self,
        explicit: Option<&IdentityRef>,
    ) -> Result<Option<SecretKey>> {
        let id = match explicit {
            Some(reference) => self.resolve_identity_ref(reference)?,
            None => match self.default_identity() {
                Some(id) => id,
                None => return Ok(None),
            },
        };
        Ok(Some(self.load_secret_key(id)?))
    }

    /// Load secret keys for decryption.
    ///
    /// When `explicit` is empty, loads all secret keys with the default first.
    /// Otherwise resolves and loads each unique identity in argument order.
    pub fn load_secret_keys(&self, explicit: &[IdentityRef]) -> Result<Vec<SecretKey>> {
        if explicit.is_empty() {
            let ids = self.secret_identities();
            let mut keys = Vec::with_capacity(ids.len());
            for id in ids {
                keys.push(self.load_secret_key(id)?);
            }
            return Ok(keys);
        }
        let mut keys = Vec::with_capacity(explicit.len());
        let mut seen = HashSet::with_capacity(explicit.len());
        for reference in explicit {
            let id = self.resolve_identity_ref(reference)?;
            if seen.insert(id) {
                keys.push(self.load_secret_key(id)?);
            }
        }
        Ok(keys)
    }

    /// Resolve a validated [`Nickname`] to its [`Identity`].
    pub fn resolve_nickname(&self, nickname: &Nickname) -> Option<Identity> {
        self.state
            .nicknames
            .binary_search_by(|(n, _)| n.as_str().cmp(nickname.as_str()))
            .ok()
            .map(|idx| self.state.nicknames[idx].1)
    }

    /// Resolve a parsed [`IdentityRef`] (128-character hex `vk` or [`Nickname`]).
    pub fn resolve_identity_ref(&self, reference: &IdentityRef) -> Result<Identity> {
        match reference {
            IdentityRef::Hex(id) => Ok(*id),
            IdentityRef::Nickname(nick) => self
                .resolve_nickname(nick)
                .ok_or_else(|| Error::UnknownNickname(nick.as_str().to_owned())),
        }
    }

    /// Return all nicknames bound to `id`, sorted by raw UTF-8 bytes.
    pub fn nicknames_for(&self, id: Identity) -> Vec<Nickname> {
        self.state
            .nicknames
            .iter()
            .filter(|(_, target)| *target == id)
            .map(|(nick, _)| nick.clone())
            .collect()
    }

    /// Return all `(nickname, identity)` entries sorted by raw UTF-8 nickname bytes.
    pub fn all_nicknames(&self) -> Vec<(Nickname, Identity)> {
        self.state.nicknames.clone()
    }

    /// Bind one or more unique `nicknames` to `target` (which must exist in
    /// the keyring) and persist atomically. Returns the resolved [`Identity`].
    pub fn add_nicknames(
        &mut self,
        target: &IdentityRef,
        nicknames: &[Nickname],
    ) -> Result<Identity> {
        self.check_writable()?;
        let id = self.resolve_identity_ref(target)?;
        self.check_nicknames_available(nicknames)?;
        if !self.contains_identity(id) {
            return Err(Error::UnknownIdentity(id));
        }
        if !nicknames.is_empty() {
            let mut next = self.state.clone();
            for nick in nicknames {
                next.nicknames.push((nick.clone(), id));
            }
            self.commit(next)?;
        }
        Ok(id)
    }

    /// Remove `nickname` and persist atomically, returning the [`Identity`] it
    /// belonged to.
    pub fn remove_nickname(&mut self, nickname: &Nickname) -> Result<Identity> {
        self.check_writable()?;
        let idx = self
            .state
            .nicknames
            .binary_search_by(|(n, _)| n.as_str().cmp(nickname.as_str()))
            .map_err(|_| Error::UnknownNickname(nickname.as_str().to_owned()))?;
        let mut next = self.state.clone();
        let (_, id) = next.nicknames.remove(idx);
        self.commit(next)?;
        Ok(id)
    }

    /// Return `true` if `id` is known to the keyring (either as a local secret
    /// identity or an imported peer identity).
    pub fn contains_identity(&self, id: Identity) -> bool {
        self.state.secrets.iter().any(|s| s.identity == id)
            || self.state.peers.iter().any(|p| p.identity == id)
    }

    /// Resolve trusted identities from the keyring.
    ///
    /// When `explicit` is empty, returns all imported peer and local secret
    /// identities in deterministic order. Otherwise resolves each
    /// [`IdentityRef`], verifies it exists in the keyring (returning
    /// [`Error::UnknownIdentity`] if not), and returns the deduplicated list
    /// in argument order.
    pub fn trusted_identities(&self, explicit: &[IdentityRef]) -> Result<Vec<Identity>> {
        if explicit.is_empty() {
            let mut out = self.peer_identities();
            out.extend(self.secret_identities());
            return Ok(out);
        }
        let mut out = Vec::with_capacity(explicit.len());
        let mut seen = HashSet::with_capacity(explicit.len());
        for reference in explicit {
            let id = self.resolve_identity_ref(reference)?;
            if !self.contains_identity(id) {
                return Err(Error::UnknownIdentity(id));
            }
            if seen.insert(id) {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// Resolve `reference` and return all active [`Recipient`] encryption
    /// targets for it at Unix timestamp `now`.
    pub fn active_recipients(&self, reference: &IdentityRef, now: u64) -> Result<Vec<Recipient>> {
        let id = self.resolve_identity_ref(reference)?;
        if let Some(peer) = self.state.peers.iter().find(|p| p.identity == id) {
            let mut out = Vec::new();
            for kem in &peer.kem_keys {
                if kem.not_before <= now && now < kem.not_after {
                    out.push(kem.recipient.clone());
                }
            }
            return Ok(out);
        }
        if let Some(secret) = self.state.secrets.iter().find(|s| s.identity == id) {
            return Ok(secret.to_secret_key()?.active_recipients(now)?);
        }
        Err(Error::UnknownIdentity(id))
    }
}

fn has_file_name(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return false;
    }
    let bytes = path.as_os_str().as_encoded_bytes();
    let is_sep = |b: u8| std::path::is_separator(char::from(b));
    if bytes.last().is_some_and(|&b| is_sep(b)) {
        return false;
    }
    if bytes.len() >= 2 && bytes[bytes.len() - 1] == b'.' && is_sep(bytes[bytes.len() - 2]) {
        return false;
    }
    true
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn lock_file_path(path: &Path) -> PathBuf {
    let mut name = OsString::from(".");
    name.push(path.file_name().expect("validated keyring file name"));
    name.push(".lock");
    parent_dir(path).join(name)
}

fn ensure_parent_dir_exists(path: &Path) -> Result<()> {
    let dir = parent_dir(path);
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir).map_err(|e| path_io_error(dir, e))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| path_io_error(dir, e))?;
    }
    Ok(())
}

fn acquire_exclusive_lock(path: &Path) -> Result<File> {
    let lock_path = lock_file_path(path);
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
    file.lock().map_err(|e| path_io_error(&lock_path, e))?;
    Ok(file)
}

fn read_keyring_file(path: &Path) -> Result<Vec<u8>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Error::NotFound),
        Err(e) => return Err(path_io_error(path, e)),
    };
    let meta = file.metadata().map_err(|e| path_io_error(path, e))?;
    if meta.is_dir() {
        return Err(path_io_error(path, std::io::ErrorKind::IsADirectory.into()));
    }
    if meta.len() > MAX_ENVELOPE_SIZE as u64 {
        return Err(Error::TooLarge);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take((MAX_ENVELOPE_SIZE + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| path_io_error(path, e))?;
    if bytes.len() > MAX_ENVELOPE_SIZE {
        return Err(Error::TooLarge);
    }
    if bytes.len() < MIN_ENVELOPE_SIZE {
        return Err(Error::UnlockFailed);
    }
    Ok(bytes)
}

fn open_existing<E>(
    path: PathBuf,
    lock: Option<File>,
    get_passphrase: impl FnOnce(Argon2Params) -> std::result::Result<Passphrase, E>,
) -> std::result::Result<UnlockedKeyring, E>
where
    E: From<Error>,
{
    let ciphertext = read_keyring_file(&path)?;
    let params = Keyring::envelope_params(&ciphertext)?;
    let passphrase = get_passphrase(params)?;
    let plain = open_envelope_with_params(&ciphertext, &passphrase, params)?;
    let state = codec::decode(&plain)?;
    Ok(UnlockedKeyring {
        path,
        _lock: lock,
        state,
        params,
        passphrase,
    })
}

fn write_atomic_private(path: &Path, data: &[u8]) -> Result<()> {
    let parent = parent_dir(path);
    let mut tmp = tempfile::Builder::new()
        .prefix(".actual-trash-keyring.")
        .tempfile_in(parent)
        .map_err(|e| path_io_error(parent, e))?;
    tmp.as_file_mut()
        .write_all(data)
        .map_err(|e| path_io_error(path, e))?;
    tmp.as_file()
        .sync_data()
        .map_err(|e| path_io_error(path, e))?;
    tmp.persist(path)
        .map_err(|e| path_io_error(path, e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::keyring::envelope::{KEY_COMMITMENT, SALT};

    fn fast_params() -> Argon2Params {
        Argon2Params::new(32_768, 2, 1).unwrap()
    }

    #[test]
    fn keyring_lifecycle_round_trip_fresh_salts_and_read_only_protection() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("data").join("keyring");

        // Opening a locked Keyring does not create files or directories.
        let keyring = Keyring::open(&path).unwrap();
        assert_eq!(keyring.path(), path.as_path());
        assert!(!keyring.exists());
        assert!(!tmp.path().join("data").exists());
        assert!(matches!(keyring.encrypted_params(), Err(Error::NotFound)));

        // Invalid directory-like paths are rejected.
        for bad in ["", "/", "dir/", "dir/."] {
            assert!(matches!(Keyring::open(bad), Err(Error::InvalidPath(_))));
        }

        // Create keyring, insert two keys, verify ordering & default behavior.
        let (mut unlocked, created) = keyring
            .unlock_or_create(
                Passphrase::new("correct horse").unwrap(),
                Some(fast_params()),
            )
            .unwrap();
        assert!(created);
        assert!(!unlocked.is_read_only());
        assert_eq!(unlocked.argon2_params(), fast_params());

        let mut sk1 = SecretKey::from_slh_seed(&[1u8; 96]);
        sk1.add_kem_seed(&[10u8; 64], 100, 200).unwrap();
        let mut sk2 = SecretKey::from_slh_seed(&[2u8; 96]);
        sk2.add_kem_seed(&[20u8; 64], 100, 200).unwrap();

        assert!(
            unlocked
                .insert_secret_key(&sk1, 10, false, &[Nickname::new("alice").unwrap()])
                .unwrap()
        );
        let first_bytes = fs::read(&path).unwrap();
        let first_salt = first_bytes[SALT].to_vec();

        // Duplicate secret identity returns typed IdentityAlreadyExists.
        assert!(matches!(
            unlocked.insert_secret_key(&sk1, 11, false, &[]),
            Err(Error::IdentityAlreadyExists(id)) if id == sk1.identity()
        ));

        // Duplicate nickname fails before generating or mutating.
        assert!(matches!(
            unlocked.generate_identity(100, 200, false, &[Nickname::new("alice").unwrap()]),
            Err(Error::NicknameInUse(_))
        ));

        assert!(!unlocked.insert_secret_key(&sk2, 11, false, &[]).unwrap());
        let second_bytes = fs::read(&path).unwrap();
        assert_ne!(&second_bytes[SALT], first_salt.as_slice());
        assert_eq!(unlocked.default_identity(), Some(sk1.identity()));
        assert_eq!(
            unlocked.secret_identities(),
            vec![sk1.identity(), sk2.identity()]
        );

        // Switching default reorders load_secret_keys(&[]) and persists.
        unlocked
            .set_default_identity(&IdentityRef::Hex(sk2.identity()))
            .unwrap();
        assert_eq!(unlocked.default_identity(), Some(sk2.identity()));

        let locked = unlocked.lock();
        assert!(locked.exists());
        assert_eq!(locked.encrypted_params().unwrap(), fast_params());

        // Custom Argon2id params are rejected on an existing keyring.
        assert!(matches!(
            Keyring::open(&path).unwrap().unlock_or_create(
                Passphrase::new("correct horse").unwrap(),
                Some(fast_params())
            ),
            Err(Error::AlreadyExists)
        ));

        // Wrong passphrase fails.
        assert!(matches!(
            Keyring::open(&path)
                .unwrap()
                .unlock_read_only(Passphrase::new("wrong").unwrap()),
            Err(Error::UnlockFailed)
        ));

        // Unlock read-only: verifies ordering, lookup, and Error::ReadOnly on every mutation.
        let mut ro = locked
            .unlock_read_only(Passphrase::new("correct horse").unwrap())
            .unwrap();
        assert!(ro.is_read_only());
        let loaded = ro.load_secret_keys(&[]).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].identity(), sk2.identity());
        assert_eq!(loaded[1].identity(), sk1.identity());

        let alice_ref = IdentityRef::parse("alice").unwrap();
        assert_eq!(ro.resolve_identity_ref(&alice_ref).unwrap(), sk1.identity());
        assert_eq!(ro.active_recipients(&alice_ref, 150).unwrap().len(), 1);
        assert!(ro.active_recipients(&alice_ref, 200).unwrap().is_empty());

        assert!(matches!(
            ro.generate_identity(100, 200, false, &[]),
            Err(Error::ReadOnly)
        ));
        assert!(matches!(
            ro.insert_secret_key(&sk1, 100, false, &[]),
            Err(Error::ReadOnly)
        ));
        assert!(matches!(
            ro.import_public_key_set(&sk1.public_key_set().unwrap(), 100, &[]),
            Err(Error::ReadOnly)
        ));
        assert!(matches!(
            ro.add_nicknames(&alice_ref, &[Nickname::new("a2").unwrap()]),
            Err(Error::ReadOnly)
        ));
        assert!(matches!(
            ro.remove_nickname(&Nickname::new("alice").unwrap()),
            Err(Error::ReadOnly)
        ));
        assert!(matches!(
            ro.set_default_identity(&alice_ref),
            Err(Error::ReadOnly)
        ));

        // Transition ro -> lock -> rw works without deadlock.
        let mut rw = ro
            .lock()
            .unlock_read_write(Passphrase::new("correct horse").unwrap())
            .unwrap();
        assert_eq!(
            rw.add_nicknames(&alice_ref, &[Nickname::new("primary").unwrap()])
                .unwrap(),
            sk1.identity()
        );
        assert_eq!(
            rw.remove_nickname(&Nickname::new("primary").unwrap())
                .unwrap(),
            sk1.identity()
        );
    }

    #[test]
    fn peer_import_merges_kem_keys_and_nicknames_are_raw_utf8() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("keyring");

        let (mut ring, _) = Keyring::open(&path)
            .unwrap()
            .unlock_or_create(Passphrase::new("café").unwrap(), Some(fast_params()))
            .unwrap();

        let mut peer_v1 = SecretKey::from_slh_seed(&[42u8; 96]);
        peer_v1.add_kem_seed(&[1u8; 64], 100, 200).unwrap();
        let pub_v1 = peer_v1.public_key_set().unwrap();

        let mut peer_v2 = SecretKey::from_slh_seed(&[42u8; 96]);
        peer_v2.add_kem_seed(&[1u8; 64], 100, 300).unwrap(); // extended window
        peer_v2.add_kem_seed(&[2u8; 64], 150, 400).unwrap(); // second KEM key
        let pub_v2 = peer_v2.public_key_set().unwrap();

        let stats1 = ring
            .import_public_key_set(&pub_v1, 120, &[Nickname::new("bob").unwrap()])
            .unwrap();
        assert!(stats1.is_new_identity);
        assert_eq!(stats1.kem_keys_added, 1);
        assert_eq!(stats1.kem_keys_updated, 0);
        assert_eq!(stats1.total_kem_keys, 1);

        let stats2 = ring
            .import_public_key_set(&pub_v2, 160, &[Nickname::new("Bob").unwrap()])
            .unwrap();
        assert!(!stats2.is_new_identity);
        assert_eq!(stats2.kem_keys_added, 1);
        assert_eq!(stats2.kem_keys_updated, 1);
        assert_eq!(stats2.total_kem_keys, 2);

        let bob_ref = IdentityRef::parse("bob").unwrap();
        assert_eq!(ring.active_recipients(&bob_ref, 120).unwrap().len(), 1);
        assert_eq!(ring.active_recipients(&bob_ref, 200).unwrap().len(), 2);
        assert_eq!(ring.active_recipients(&bob_ref, 300).unwrap().len(), 1);
        assert_eq!(ring.active_recipients(&bob_ref, 400).unwrap().len(), 0);

        // Raw UTF-8 passphrase: NFD fails to unlock NFC keyring.
        drop(ring);
        assert!(matches!(
            Keyring::open(&path)
                .unwrap()
                .unlock_read_only(Passphrase::new("cafe\u{301}").unwrap()),
            Err(Error::UnlockFailed)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn read_only_unlock_works_in_read_only_directory_without_lockfile() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("ro");
        let path = dir.join("keyring");

        let (mut ring, _) = Keyring::open(&path)
            .unwrap()
            .unlock_or_create(Passphrase::new("pw").unwrap(), Some(fast_params()))
            .unwrap();
        let sk = SecretKey::from_slh_seed(&[7u8; 96]);
        ring.insert_secret_key(&sk, 100, true, &[]).unwrap();
        drop(ring);

        // Remove the writer lockfile and make directory and file read-only.
        let lock = lock_file_path(&path);
        if lock.exists() {
            fs::remove_file(&lock).unwrap();
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();

        let ro = Keyring::open(&path)
            .unwrap()
            .unlock_read_only(Passphrase::new("pw").unwrap())
            .unwrap();
        assert_eq!(ro.default_identity(), Some(sk.identity()));
        assert!(!lock.exists());
        drop(ro);

        // Restore write permissions so TempDir cleanup succeeds.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn failed_save_does_not_corrupt_in_memory_state() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("dir");
        let path = dir.join("keyring");

        let (mut ring, _) = Keyring::open(&path)
            .unwrap()
            .unlock_or_create(Passphrase::new("pw").unwrap(), Some(fast_params()))
            .unwrap();
        let sk = SecretKey::from_slh_seed(&[8u8; 96]);
        ring.insert_secret_key(&sk, 100, true, &[Nickname::new("alice").unwrap()])
            .unwrap();

        // Make parent dir read-only so atomic temp file creation fails during save.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        let err = ring.add_nicknames(
            &IdentityRef::Hex(sk.identity()),
            &[Nickname::new("ghost").unwrap()],
        );
        assert!(err.is_err());

        // In-memory state must NOT contain the failed nickname!
        assert!(
            ring.resolve_nickname(&Nickname::new("ghost").unwrap())
                .is_none()
        );
        assert_eq!(
            ring.nicknames_for(sk.identity()),
            vec![Nickname::new("alice").unwrap()]
        );

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn reference_keyring_vector_unlocks_end_to_end() {
        use crate::vectors::KEYS;

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("keyring");
        fs::write(&path, KEYS.bytes_vec("keyring_envelope")).unwrap();

        let unlocked = Keyring::open(&path)
            .unwrap()
            .unlock_read_only(Passphrase::new(KEYS.field("passphrase")).unwrap())
            .unwrap();
        let expected_vk = Identity::from_bytes(KEYS.bytes::<64>("vk"));
        assert_eq!(unlocked.default_identity(), Some(expected_vk));
        assert_eq!(
            unlocked.resolve_nickname(&Nickname::new("alice").unwrap()),
            Some(expected_vk)
        );
        let sk = unlocked.load_secret_key(expected_vk).unwrap();
        assert_eq!(sk.slh_secret_key_bytes(), &KEYS.bytes::<128>("sk"));
        assert_eq!(sk.kem_key_count(), 2);
    }

    #[test]
    fn corrupt_header_kcm_or_tag_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("keyring");
        let (mut ring, _) = Keyring::open(&path)
            .unwrap()
            .unlock_or_create(Passphrase::new("pw").unwrap(), Some(fast_params()))
            .unwrap();
        ring.insert_secret_key(&SecretKey::from_slh_seed(&[3u8; 96]), 1, true, &[])
            .unwrap();
        drop(ring);

        let original = fs::read(&path).unwrap();
        for &offset in &[
            0usize,
            6,
            HEADER.end - 1,
            KEY_COMMITMENT.start,
            original.len() - 1,
        ] {
            let mut mutated = original.clone();
            mutated[offset] ^= 1;
            fs::write(&path, &mutated).unwrap();
            assert!(
                matches!(
                    Keyring::open(&path)
                        .unwrap()
                        .unlock_read_only(Passphrase::new("pw").unwrap()),
                    Err(Error::UnlockFailed)
                ),
                "offset {offset} was not rejected"
            );
        }
    }

    proptest! {
        #![proptest_config(crate::proptest_config(32, file!()))]

        #[test]
        fn keyring_envelope_rejects_any_mutation_or_truncation(
            op in 0u8..3,
            pos_seed in any::<usize>(),
            bit in 0u8..8,
        ) {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("keyring");
            let pw = Passphrase::new("prop-pw").unwrap();
            let (mut ring, _) = Keyring::open(&path)
                .unwrap()
                .unlock_or_create(pw, Some(fast_params()))
                .unwrap();
            ring.insert_secret_key(&SecretKey::from_slh_seed(&[5u8; 96]), 1, true, &[])
                .unwrap();
            drop(ring);

            let original = fs::read(&path).unwrap();
            let mutated = match op {
                0 => {
                    let mut m = original.clone();
                    let idx = pos_seed % m.len();
                    m[idx] ^= 1u8 << bit;
                    m
                }
                1 => {
                    let cut = pos_seed % original.len();
                    original[..cut].to_vec()
                }
                _ => {
                    let mut m = original.clone();
                    m.push(bit);
                    m
                }
            };
            fs::write(&path, &mutated).unwrap();
            let res = Keyring::open(&path)
                .unwrap()
                .unlock_read_only(Passphrase::new("prop-pw").unwrap());
            prop_assert!(res.is_err());
        }
    }
}
