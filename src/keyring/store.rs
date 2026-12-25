//! Unified locked ([`Keyring`]) and unlocked ([`UnlockedKeyring`]) keyring handles.
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

use super::{
    Argon2Params, Error, IdentityRef, ImportStats, KeyringDir, Nickname, Passphrase, PublicKeyring,
    Result, SecretKeyring,
};
use crate::{Identity, PublicKeySet, Recipient, SecretKey};

fn ensure_public_ro<'a>(
    dir: &KeyringDir,
    slot: &'a mut Option<PublicKeyring>,
) -> Result<Option<&'a PublicKeyring>> {
    if slot.is_none() {
        *slot = PublicKeyring::open_existing(dir)?;
    }
    Ok(slot.as_ref())
}

fn ensure_public_rw<'a>(
    dir: &KeyringDir,
    slot: &'a mut Option<PublicKeyring>,
) -> Result<&'a mut PublicKeyring> {
    if slot.is_none() {
        *slot = Some(PublicKeyring::open_or_create(dir)?);
    }
    Ok(slot.as_mut().expect("public keyring initialized"))
}

/// A locked local keyring bound to a directory path.
///
/// Constructing a [`Keyring`] validates the directory path without touching
/// disk or acquiring locks. While locked, public operations (importing `.pub`
/// files without nicknames, listing public identities, looking up recipient
/// encryption keys, and inspecting the encrypted header's [`Argon2Params`])
/// work without a passphrase.
///
/// Call [`Self::unlock_read_only`], [`Self::unlock_read_write`], or
/// [`Self::unlock_or_create`] (or their `*_with` lazy-passphrase variants) to
/// transition into an [`UnlockedKeyring`].
pub struct Keyring {
    dir: KeyringDir,
    public: Option<PublicKeyring>,
}

impl Keyring {
    /// Maximum encrypted secret store file size in bytes (64 MiB).
    pub const MAX_SECRET_FILE_SIZE: usize = SecretKeyring::MAX_FILE_SIZE;

    /// Instantiate a locked keyring at `dir` without creating files or
    /// acquiring locks.
    ///
    /// # Errors
    /// Returns [`Error::InvalidDirectory`] if `dir` is empty.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        Ok(Self {
            dir: KeyringDir::new(dir)?,
            public: None,
        })
    }

    /// Instantiate a locked keyring at the default directory
    /// (`ACTUAL_TRASH_DATA_DIR` or the platform application-data directory).
    ///
    /// # Errors
    /// Returns [`Error::InvalidDirectory`] if no platform default directory
    /// can be determined.
    pub fn open_default() -> Result<Self> {
        Ok(Self {
            dir: KeyringDir::default_dir()?,
            public: None,
        })
    }

    /// Instantiate a locked keyring from an optional override path, falling
    /// back to [`Self::open_default`].
    ///
    /// # Errors
    /// Returns [`Error::InvalidDirectory`] if `override_dir` is empty or the
    /// platform default directory cannot be determined.
    pub fn resolve(override_dir: Option<PathBuf>) -> Result<Self> {
        Ok(Self {
            dir: KeyringDir::resolve(override_dir)?,
            public: None,
        })
    }

    /// Return the keyring directory path.
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Validate a secret keyring envelope's length bounds, magic/version, and
    /// Argon2id parameters, returning its [`Argon2Params`] without allocating
    /// Argon2id memory.
    ///
    /// # Errors
    /// Returns [`Error::TooLarge`] if `bytes` exceeds [`Self::MAX_SECRET_FILE_SIZE`],
    /// or [`Error::UnlockFailed`] if the envelope is truncated or has an
    /// invalid magic, version, or Argon2id parameters.
    pub fn envelope_params(bytes: &[u8]) -> Result<Argon2Params> {
        SecretKeyring::envelope_params(bytes)
    }

    /// Inspect the encrypted secret store header in this keyring and return
    /// its [`Argon2Params`] without unlocking it or allocating Argon2id memory.
    ///
    /// # Errors
    /// Returns [`Error::NotFound`] if the secret store does not exist yet,
    /// [`Error::TooLarge`] if it exceeds [`Self::MAX_SECRET_FILE_SIZE`], or
    /// [`Error::UnlockFailed`] if the header is invalid.
    pub fn encrypted_params(&self) -> Result<Argon2Params> {
        SecretKeyring::encrypted_params(&self.dir)
    }

    /// Return `true` if the locked keyring contains at least one public
    /// identity (opening and validating the public store without creating files).
    ///
    /// Useful for failing fast on an empty or corrupt keyring before unlocking
    /// with Argon2id.
    pub fn has_identities(&mut self) -> Result<bool> {
        match ensure_public_ro(&self.dir, &mut self.public)? {
            Some(public) => public.has_identities(),
            None => Ok(false),
        }
    }

    /// Import a verified [`PublicKeySet`] into the keyring without unlocking
    /// it (no nicknames are assigned).
    pub fn import_public_key_set(&mut self, set: &PublicKeySet, now: u64) -> Result<ImportStats> {
        let public = ensure_public_rw(&self.dir, &mut self.public)?;
        public.import_public_key_set(set, now)
    }

    /// Return `true` if `id` is stored in the public key store.
    pub fn contains_identity(&mut self, id: Identity) -> Result<bool> {
        match ensure_public_ro(&self.dir, &mut self.public)? {
            Some(public) => public.contains_identity(id),
            None => Ok(false),
        }
    }

    /// Return all identities in the public key store in deterministic order.
    pub fn identities(&mut self) -> Result<Vec<Identity>> {
        match ensure_public_ro(&self.dir, &mut self.public)? {
            Some(public) => public.all_identities(),
            None => Ok(Vec::new()),
        }
    }

    /// Resolve trusted identities from the public key store.
    ///
    /// When `explicit` is empty, returns all identities in the public store.
    /// Otherwise verifies every requested [`Identity`] exists in the public
    /// store and returns them deduplicated in argument order.
    pub fn trusted_identities(&mut self, explicit: &[Identity]) -> Result<Vec<Identity>> {
        let Some(public) = ensure_public_ro(&self.dir, &mut self.public)? else {
            if let Some(&first) = explicit.first() {
                return Err(Error::UnknownIdentity(first));
            }
            return Ok(Vec::new());
        };
        if explicit.is_empty() {
            return public.all_identities();
        }
        let mut out = Vec::with_capacity(explicit.len());
        let mut seen = HashSet::with_capacity(explicit.len());
        for &id in explicit {
            if !public.contains_identity(id)? {
                return Err(Error::UnknownIdentity(id));
            }
            if seen.insert(id) {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// Return all active [`Recipient`] encryption targets for `id` at Unix
    /// timestamp `now`.
    pub fn active_recipients(&mut self, id: Identity, now: u64) -> Result<Vec<Recipient>> {
        let Some(public) = ensure_public_ro(&self.dir, &mut self.public)? else {
            return Err(Error::UnknownIdentity(id));
        };
        public.active_recipients(id, now)
    }

    /// Unlock the keyring for read-only operations (shared lock).
    pub fn unlock_read_only(self, passphrase: Passphrase) -> Result<UnlockedKeyring> {
        self.unlock_read_only_with(|_| Ok::<_, Error>(passphrase))
    }

    /// Unlock the keyring for read-only operations, reading the passphrase
    /// lazily after acquiring the shared lock and validating the header's
    /// [`Argon2Params`].
    pub fn unlock_read_only_with<E>(
        self,
        get_passphrase: impl FnOnce(Argon2Params) -> std::result::Result<Passphrase, E>,
    ) -> std::result::Result<UnlockedKeyring, E>
    where
        E: From<Error>,
    {
        let secret = SecretKeyring::open_read_only_with(&self.dir, get_passphrase)?;
        Ok(UnlockedKeyring {
            dir: self.dir,
            public: self.public,
            secret,
        })
    }

    /// Unlock an existing keyring for read-write mutations (exclusive lock).
    pub fn unlock_read_write(self, passphrase: Passphrase) -> Result<UnlockedKeyring> {
        self.unlock_read_write_with(|_| Ok::<_, Error>(passphrase))
    }

    /// Unlock an existing keyring for read-write mutations, reading the
    /// passphrase lazily after acquiring the exclusive lock and validating the
    /// header's [`Argon2Params`].
    pub fn unlock_read_write_with<E>(
        self,
        get_passphrase: impl FnOnce(Argon2Params) -> std::result::Result<Passphrase, E>,
    ) -> std::result::Result<UnlockedKeyring, E>
    where
        E: From<Error>,
    {
        let secret = SecretKeyring::open_read_write_with(&self.dir, get_passphrase)?;
        Ok(UnlockedKeyring {
            dir: self.dir,
            public: self.public,
            secret,
        })
    }

    /// Open an existing keyring for read-write mutations, or initialize a new
    /// keyring in memory (saved automatically on the first mutation).
    ///
    /// Returns `(unlocked, created)`. `custom_params` is only allowed when
    /// creating a new keyring; passing `Some(_)` when the secret store already
    /// exists returns [`Error::AlreadyExists`].
    pub fn unlock_or_create(
        self,
        passphrase: Passphrase,
        custom_params: Option<Argon2Params>,
    ) -> Result<(UnlockedKeyring, bool)> {
        let (secret, created) =
            SecretKeyring::open_or_create(&self.dir, passphrase, custom_params)?;
        Ok((
            UnlockedKeyring {
                dir: self.dir,
                public: self.public,
                secret,
            },
            created,
        ))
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
        let (secret, created) = SecretKeyring::open_or_create_with(
            &self.dir,
            custom_params,
            get_existing_passphrase,
            get_new_passphrase,
        )?;
        Ok((
            UnlockedKeyring {
                dir: self.dir,
                public: self.public,
                secret,
            },
            created,
        ))
    }
}

/// An unlocked local keyring holding the decrypted secret store and advisory
/// lock.
///
/// Every mutating method persists changes atomically across both the encrypted
/// secret store and plaintext public store, and returns [`Error::ReadOnly`] if
/// the keyring was unlocked via [`Keyring::unlock_read_only`].
///
/// Dropping an [`UnlockedKeyring`] (or calling [`Self::lock`]) zeroizes
/// in-memory secret tables and releases the advisory lock.
pub struct UnlockedKeyring {
    dir: KeyringDir,
    public: Option<PublicKeyring>,
    secret: SecretKeyring,
}

impl UnlockedKeyring {
    /// Return the keyring directory path.
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Return the [`Argon2Params`] configured for this keyring.
    pub fn argon2_params(&self) -> Argon2Params {
        self.secret.params()
    }

    /// Return `true` if this keyring was unlocked read-only.
    pub fn is_read_only(&self) -> bool {
        self.secret.check_writable().is_err()
    }

    /// Lock this keyring, dropping the decrypted secret store and advisory
    /// lock, and return the locked [`Keyring`].
    pub fn lock(self) -> Keyring {
        let Self {
            dir,
            public,
            secret,
        } = self;
        drop(secret);
        Keyring { dir, public }
    }

    /// Generate a fresh [`SecretKey`] with an initial timed `ML-KEM-1024` key
    /// valid for `[now, not_after)`, store it in the keyring, mirror its
    /// public keys, and persist atomically.
    ///
    /// Nickname uniqueness and availability are verified before generating
    /// key material or opening the public store.
    pub fn generate_identity(
        &mut self,
        now: u64,
        not_after: u64,
        set_default: bool,
        nicknames: &[Nickname],
    ) -> Result<SecretKey> {
        self.secret.check_writable()?;
        self.secret.check_nicknames_available(nicknames)?;
        let key = SecretKey::generate(now, not_after)?;
        self.insert_secret_key(&key, now, set_default, nicknames)?;
        Ok(key)
    }

    /// Store a caller-supplied [`SecretKey`], mirror its public keys, and
    /// persist atomically. Returns `true` if the identity is now the default.
    pub fn insert_secret_key(
        &mut self,
        key: &SecretKey,
        now: u64,
        set_default: bool,
        nicknames: &[Nickname],
    ) -> Result<bool> {
        self.secret.check_writable()?;
        self.secret.check_nicknames_available(nicknames)?;
        let public = ensure_public_rw(&self.dir, &mut self.public)?;
        let secret = &mut self.secret;
        let mut became_default = false;
        public.upsert_local_key_then(key, now, || {
            became_default = secret.insert_secret_key(key, now, set_default, nicknames)?;
            secret.save()
        })?;
        Ok(became_default)
    }

    /// Import a verified [`PublicKeySet`], optionally binding unique
    /// `nicknames`, and persist atomically across both stores.
    pub fn import_public_key_set(
        &mut self,
        set: &PublicKeySet,
        now: u64,
        nicknames: &[Nickname],
    ) -> Result<ImportStats> {
        self.secret.check_writable()?;
        if !nicknames.is_empty() {
            self.secret.check_nicknames_available(nicknames)?;
        }
        let public = ensure_public_rw(&self.dir, &mut self.public)?;
        let secret = &mut self.secret;
        public.import_public_key_set_then(set, now, |_| {
            if !nicknames.is_empty() {
                secret.add_nicknames(set.identity(), nicknames)?;
                secret.save()?;
            }
            Ok::<_, Error>(())
        })
    }

    /// Return the default secret identity, if any.
    pub fn default_identity(&self) -> Result<Option<Identity>> {
        self.secret.default_identity()
    }

    /// Set the default secret identity and persist the change. Returns the
    /// resolved [`Identity`].
    pub fn set_default_identity(&mut self, target: &IdentityRef) -> Result<Identity> {
        self.secret.check_writable()?;
        let id = self.secret.resolve_identity_ref(target)?;
        self.secret.set_default_identity(id)?;
        self.secret.save()?;
        Ok(id)
    }

    /// Return all secret identities, ordered with the default identity first,
    /// without loading secret key material.
    pub fn secret_identities(&self) -> Result<Vec<Identity>> {
        self.secret.secret_identities()
    }

    /// Load a single [`SecretKey`] by [`Identity`].
    pub fn load_secret_key(&self, id: Identity) -> Result<SecretKey> {
        self.secret.load_secret_key(id)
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
            Some(reference) => self.secret.resolve_identity_ref(reference)?,
            None => match self.secret.default_identity()? {
                Some(id) => id,
                None => return Ok(None),
            },
        };
        Ok(Some(self.secret.load_secret_key(id)?))
    }

    /// Load secret keys for decryption.
    ///
    /// When `explicit` is empty, loads all secret keys with the default first.
    /// Otherwise resolves and loads each unique identity in argument order.
    pub fn load_secret_keys(&self, explicit: &[IdentityRef]) -> Result<Vec<SecretKey>> {
        if explicit.is_empty() {
            return self.secret.load_all_secret_keys_default_first();
        }
        let mut keys = Vec::with_capacity(explicit.len());
        let mut seen = HashSet::with_capacity(explicit.len());
        for reference in explicit {
            let id = self.secret.resolve_identity_ref(reference)?;
            if seen.insert(id) {
                keys.push(self.secret.load_secret_key(id)?);
            }
        }
        Ok(keys)
    }

    /// Resolve a validated [`Nickname`] to its [`Identity`].
    pub fn resolve_nickname(&self, nickname: &Nickname) -> Result<Option<Identity>> {
        self.secret.resolve_nickname(nickname)
    }

    /// Resolve a parsed [`IdentityRef`] (128-character hex `vk` or [`Nickname`]).
    pub fn resolve_identity_ref(&self, reference: &IdentityRef) -> Result<Identity> {
        self.secret.resolve_identity_ref(reference)
    }

    /// Return all nicknames bound to `id`, sorted by raw UTF-8 bytes.
    pub fn nicknames_for(&self, id: Identity) -> Result<Vec<Nickname>> {
        self.secret.nicknames_for(id)
    }

    /// Return all `(nickname, identity)` entries sorted by raw UTF-8 nickname bytes.
    pub fn all_nicknames(&self) -> Result<Vec<(Nickname, Identity)>> {
        self.secret.all_nicknames()
    }

    /// Bind one or more unique `nicknames` to `target` (which must exist in
    /// the keyring) and persist the change. Returns the resolved [`Identity`].
    pub fn add_nicknames(
        &mut self,
        target: &IdentityRef,
        nicknames: &[Nickname],
    ) -> Result<Identity> {
        self.secret.check_writable()?;
        let id = self.secret.resolve_identity_ref(target)?;
        self.secret.check_nicknames_available(nicknames)?;
        if !self.contains_identity(id)? {
            return Err(Error::UnknownIdentity(id));
        }
        if !nicknames.is_empty() {
            self.secret.add_nicknames(id, nicknames)?;
            self.secret.save()?;
        }
        Ok(id)
    }

    /// Remove `nickname` and persist the change, returning the [`Identity`] it
    /// belonged to.
    pub fn remove_nickname(&mut self, nickname: &Nickname) -> Result<Identity> {
        self.secret.check_writable()?;
        let id = self.secret.remove_nickname(nickname)?;
        self.secret.save()?;
        Ok(id)
    }

    /// Return `true` if `id` is known to the keyring (either as a local secret
    /// identity or an imported public identity).
    pub fn contains_identity(&mut self, id: Identity) -> Result<bool> {
        let known_secret = self.secret.contains_secret_identity(id)?;
        let known_public = match ensure_public_ro(&self.dir, &mut self.public)? {
            Some(public) => public.contains_identity(id)?,
            None => false,
        };
        Ok(known_secret || known_public)
    }

    /// Resolve trusted identities across both secret and public stores.
    ///
    /// When `explicit` is empty, returns the deduplicated union of public and
    /// secret identities. Otherwise resolves each [`IdentityRef`], verifies it
    /// exists in the keyring (returning [`Error::UnknownIdentity`] if not),
    /// and returns the deduplicated list in argument order.
    pub fn trusted_identities(&mut self, explicit: &[IdentityRef]) -> Result<Vec<Identity>> {
        let public = ensure_public_ro(&self.dir, &mut self.public)?;
        if explicit.is_empty() {
            let mut out = match public {
                Some(ring) => ring.all_identities()?,
                None => Vec::new(),
            };
            let mut seen: HashSet<Identity> = out.iter().copied().collect();
            for id in self.secret.secret_identities()? {
                if seen.insert(id) {
                    out.push(id);
                }
            }
            return Ok(out);
        }
        let mut out = Vec::with_capacity(explicit.len());
        let mut seen = HashSet::with_capacity(explicit.len());
        for reference in explicit {
            let id = self.secret.resolve_identity_ref(reference)?;
            let known_public = match public {
                Some(ring) => ring.contains_identity(id)?,
                None => false,
            };
            let known_secret = self.secret.contains_secret_identity(id)?;
            if !known_public && !known_secret {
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
    pub fn active_recipients(
        &mut self,
        reference: &IdentityRef,
        now: u64,
    ) -> Result<Vec<Recipient>> {
        let id = self.secret.resolve_identity_ref(reference)?;
        if let Some(public) = ensure_public_ro(&self.dir, &mut self.public)?
            && public.contains_identity(id)?
        {
            return public.active_recipients(id, now);
        }
        if self.secret.contains_secret_identity(id)? {
            return Ok(self.secret.load_secret_key(id)?.active_recipients(now)?);
        }
        Err(Error::UnknownIdentity(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_params() -> Argon2Params {
        Argon2Params::new(32_768, 2, 1).unwrap()
    }

    #[test]
    fn unified_keyring_lifecycle_and_state_transitions() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("ring");

        // Creating a locked Keyring does not create files or directories.
        let keyring = Keyring::open(&data).unwrap();
        assert_eq!(keyring.path(), data.as_path());
        assert!(!data.exists());
        assert!(matches!(keyring.encrypted_params(), Err(Error::NotFound)));

        // Transition locked -> unlocked (create), generate an identity, then lock().
        let (mut unlocked, created) = keyring
            .unlock_or_create(Passphrase::new("secret").unwrap(), Some(fast_params()))
            .unwrap();
        assert!(created);
        assert!(!unlocked.is_read_only());
        assert_eq!(unlocked.argon2_params(), fast_params());

        let alice = unlocked
            .generate_identity(100, 200, false, &[Nickname::new("alice").unwrap()])
            .unwrap();
        assert_eq!(unlocked.default_identity().unwrap(), Some(alice.identity()));

        // Duplicate nickname is rejected before generating or mutating.
        assert!(matches!(
            unlocked.generate_identity(100, 200, false, &[Nickname::new("alice").unwrap()]),
            Err(Error::NicknameInUse(_))
        ));

        let mut locked = unlocked.lock();
        assert_eq!(locked.encrypted_params().unwrap(), fast_params());
        assert!(locked.contains_identity(alice.identity()).unwrap());
        assert_eq!(locked.identities().unwrap(), vec![alice.identity()]);
        assert_eq!(
            locked
                .active_recipients(alice.identity(), 150)
                .unwrap()
                .len(),
            1
        );

        // Unlock read-only and verify mutations fail with Error::ReadOnly.
        let mut ro = locked
            .unlock_read_only(Passphrase::new("secret").unwrap())
            .unwrap();
        assert!(ro.is_read_only());
        let alice_ref = IdentityRef::parse("alice").unwrap();
        assert_eq!(
            ro.load_acting_secret_key(Some(&alice_ref))
                .unwrap()
                .unwrap()
                .identity(),
            alice.identity()
        );
        assert_eq!(ro.active_recipients(&alice_ref, 150).unwrap().len(), 1);
        assert!(matches!(
            ro.generate_identity(100, 200, false, &[]),
            Err(Error::ReadOnly)
        ));
        assert!(matches!(
            ro.insert_secret_key(&alice, 100, false, &[]),
            Err(Error::ReadOnly)
        ));
        assert!(matches!(
            ro.import_public_key_set(&alice.public_key_set().unwrap(), 100, &[]),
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

        // Transition ro -> lock -> rw works without flock self-deadlock.
        let mut rw = ro
            .lock()
            .unlock_read_write(Passphrase::new("secret").unwrap())
            .unwrap();
        let added = rw
            .add_nicknames(&alice_ref, &[Nickname::new("primary").unwrap()])
            .unwrap();
        assert_eq!(added, alice.identity());
        assert_eq!(
            rw.remove_nickname(&Nickname::new("primary").unwrap())
                .unwrap(),
            alice.identity()
        );
    }

    #[test]
    fn nickname_precheck_avoids_creating_public_store_and_trust_unions_both_stores() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("ring");

        let (mut unlocked, _) = Keyring::open(&data)
            .unwrap()
            .unlock_or_create(Passphrase::new("pw").unwrap(), Some(fast_params()))
            .unwrap();

        let mut peer = SecretKey::from_slh_seed(&[21u8; 96]);
        peer.add_kem_seed(&[22u8; 64], 100, 200).unwrap();
        let peer_pub = peer.public_key_set().unwrap();

        // Duplicate nickname in batch fails before creating public.db.
        assert!(matches!(
            unlocked.import_public_key_set(
                &peer_pub,
                150,
                &[Nickname::new("bob").unwrap(), Nickname::new("bob").unwrap()],
            ),
            Err(Error::DuplicateNickname(_))
        ));
        assert!(!data.join("public.db").exists());

        // Unknown identity cannot receive nicknames.
        assert!(matches!(
            unlocked.add_nicknames(&IdentityRef::Hex(peer.identity()), &[Nickname::new("bob").unwrap()]),
            Err(Error::UnknownIdentity(id)) if id == peer.identity()
        ));

        // Insert a local key and import peer with nickname.
        let local = SecretKey::from_slh_seed(&[31u8; 96]);
        unlocked
            .insert_secret_key(&local, 150, true, &[Nickname::new("me").unwrap()])
            .unwrap();
        let stats = unlocked
            .import_public_key_set(&peer_pub, 150, &[Nickname::new("bob").unwrap()])
            .unwrap();
        assert!(stats.is_new_identity);

        // Even if public.db is removed, unlocked keyring still trusts and resolves local secret keys.
        drop(unlocked.lock());
        std::fs::remove_file(data.join("public.db")).unwrap();
        let mut unlocked = Keyring::open(&data)
            .unwrap()
            .unlock_read_only(Passphrase::new("pw").unwrap())
            .unwrap();
        let trusted = unlocked
            .trusted_identities(&[IdentityRef::parse("me").unwrap()])
            .unwrap();
        assert_eq!(trusted, vec![local.identity()]);
        assert_eq!(
            unlocked.trusted_identities(&[]).unwrap(),
            vec![local.identity()]
        );

        // Locked keyring sees only public.db (now absent).
        let mut locked = unlocked.lock();
        assert!(locked.trusted_identities(&[]).unwrap().is_empty());
        assert!(matches!(
            locked.trusted_identities(&[local.identity()]),
            Err(Error::UnknownIdentity(id)) if id == local.identity()
        ));
    }
}
