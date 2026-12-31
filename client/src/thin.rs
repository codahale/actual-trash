//! Thin-client state and synchronization for KEYS.md §8.
//!
//! Store the private profile on trusted local storage. It contains plaintext
//! secret keys. An older complete backup can lose revocations or authorizations.
//! Network operations never refresh the offline status of incidental identities.

#[cfg(feature = "sync")]
mod audit;
#[cfg(feature = "sync")]
mod bucket;
mod codec;
mod local;
#[cfg(feature = "sync")]
mod net;
#[cfg(any(test, feature = "fuzzing"))]
#[doc(hidden)]
pub mod offline;
mod pin;
#[cfg(test)]
mod properties;
#[cfg(test)]
#[path = "../../test-support/proptest.rs"]
mod proptest_config;
mod protection;
mod storage;
#[cfg(any(test, feature = "fuzzing"))]
#[allow(dead_code)]
#[path = "../../test-support/vector.rs"]
mod vector;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use net::scenarios;

#[cfg(feature = "sync")]
use actual_trash_keys::{VerifiedEvent, directory::Openings};
pub use local::{Publication, SecureEnclaveKey, StoredSigner, valid_piv_slot};
#[cfg(feature = "sync")]
pub use net::Network;
use protection::Evidence;
use storage::Storage;
use verified_garbage::hashes::sha512::Sha512;

#[cfg(feature = "sync")]
mod refresh;
#[cfg(feature = "sync")]
pub use refresh::{RefreshWarning, Report, Selection};

use crate::{KeyUse, Sender};
use actual_trash_keys::{
    DecapsulationKey1024, EncapsulationKey1024 as Key, Identity, VerifyingKey87,
    certificate::Pins,
    directory::{Leaf, Value},
    leaf_hash,
    tlog::{Frontier, Hash},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    path::Path,
    sync::Arc,
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Deployment<'a> {
    pub log: (&'a VerifyingKey87, &'a str),
    pub witnesses: Vec<&'a VerifyingKey87>,
    pub threshold: usize,
    pub faults: usize,
    pub directories: Vec<&'a str>,
}

impl<'a> Deployment<'a> {
    pub fn pins(&self) -> Result<Pins<'a>> {
        Pins::new(
            self.log.0,
            self.witnesses.iter().copied(),
            self.threshold,
            self.faults,
        )
        .map_err(|_| Error::Configuration)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Verified,
    ClockError,
    StaleCheckpoint,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Freshness {
    pub status: Option<Status>,
    pub observed: Option<u64>,
    pub local: Option<u64>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub leaf: Leaf,
    pub key: Option<Box<Key>>,
}
impl Entry {
    pub fn empty(id: Identity) -> Self {
        Self {
            leaf: Leaf::empty(id),
            key: None,
        }
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    pub size: Option<u64>,
    pub entry: Option<Entry>,
    pub freshness: Freshness,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    pub authorized: bool,
    pub included: bool,
    pub effective: bool,
}
#[derive(Clone)]
enum SavedSigner {
    Software(Zeroizing<[u8; 32]>),
    Token(Box<VerifyingKey87>, u32, u8),
    Enclave(Box<VerifyingKey87>, Zeroizing<Vec<u8>>),
}
#[derive(Clone)]
struct Receiver {
    key: Box<Key>,
    seed: Zeroizing<[u8; 64]>,
    retired: Option<u64>,
}
#[derive(Clone, Default)]
pub struct Owner {
    pub audit: Coverage,
    /// Last completed audit's checkpoint. During recovery it can survive
    /// as a continuity anchor even when replay starts from an empty audit.
    pub checkpoint: Option<Arc<[u8]>>,
    pub pending: u64,
    pub recovery: bool,
    // A released encryption publication can still take effect after key deletion.
    authorized_encryption: bool,
    pub publications: BTreeMap<Hash, Flags>,
    pub unresolved: BTreeSet<(u64, Hash)>,
    retries: BTreeMap<Hash, Vec<u8>>,
    signer: Option<SavedSigner>,
    retention: u8,
    receivers: Vec<Receiver>,
}
#[derive(Clone, Default)]
struct Pin {
    highest: Option<u64>,
    certificate: Option<Arc<[u8]>>,
    frontier: Option<Frontier>,
    reset: bool,
}
#[derive(Clone, Default)]
struct Profile {
    pin: Pin,
    names: BTreeMap<String, Identity>,
    contacts: BTreeMap<Identity, Coverage>,
    owners: BTreeMap<Identity, Owner>,
    // Nonempty, in order of retention. The first remains the default export.
    revocations: BTreeMap<Identity, Vec<Vec<u8>>>,
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Configuration,
    Corrupt,
    Uninitialized,
    AlreadyExists,
    Stale,
    PinLost,
    InvalidProof,
    InvalidResponse,
    InvalidEvent,
    InvalidBackup,
    InvalidNickname,
    ContactConflict,
    UncheckedContact(Identity),
    UnknownOwner,
    Revoked,
    Restricted,
    MissingSigningKey,
    MissingReceiver,
    KeyMismatch,
    NoPendingPublication,
    InvalidHardwareKey,
    SigningKeyConflict,
    OperatorKey,
    Randomness,
    Cryptography,
    Signing(&'static str),
    Io(io::Error),
    CommitUnknown(io::Error),
    Transport(Box<dyn std::error::Error + Send + Sync>),
    Http(u16),
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<actual_trash_keys::certificate::Error> for Error {
    fn from(_: actual_trash_keys::certificate::Error) -> Self {
        Self::InvalidProof
    }
}
impl From<actual_trash_keys::directory::Error> for Error {
    fn from(_: actual_trash_keys::directory::Error) -> Self {
        Self::InvalidProof
    }
}
impl From<actual_trash_keys::tlog::Error> for Error {
    fn from(_: actual_trash_keys::tlog::Error) -> Self {
        Self::InvalidProof
    }
}
impl From<actual_trash_keys::Error> for Error {
    fn from(_: actual_trash_keys::Error) -> Self {
        Self::InvalidEvent
    }
}
impl std::error::Error for Error {}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Configuration => "invalid deployment or mismatched pins",
            Self::Corrupt => "inconsistent client records",
            Self::Uninitialized => "missing client store",
            Self::AlreadyExists => "client store already exists",
            Self::Stale => "client state changed during the operation",
            Self::PinLost => "latest checkpoint unavailable, restore it or explicitly authorize loss of continuity",
            Self::InvalidProof => "checkpoint, proof or history verification failed",
            Self::InvalidResponse => "invalid key distribution response",
            Self::InvalidEvent => "invalid key event or predecessor",
            Self::InvalidBackup => "invalid or mismatched backup",
            Self::InvalidNickname => "invalid contact nickname",
            Self::ContactConflict => "unknown contact or conflicting contact binding",
            Self::UncheckedContact(id) => return write!(f, "contact {id} has no verified coverage. Refresh the contact before encrypting"),
            Self::UnknownOwner => "unknown local identity",
            Self::Revoked => "identity revoked",
            Self::Restricted => "owner audit or recovery incomplete, or unknown publication detected",
            Self::MissingSigningKey => "no local signing key",
            Self::MissingReceiver => "no matching receiver key",
            Self::KeyMismatch => "key does not match the identity or publication",
            Self::NoPendingPublication => "no retry available for this publication",
            Self::InvalidHardwareKey => "invalid hardware key",
            Self::SigningKeyConflict => "identity already bound to another signing key",
            Self::OperatorKey => "operator keys cannot be used as local identities",
            Self::Randomness => "could not generate fresh randomness",
            Self::Cryptography => "key generation or signing failed",
            Self::Signing(why) => why,
            Self::Io(e) => return e.fmt(f),
            Self::CommitUnknown(e) => return write!(f,"unconfirmed client commit ({e}), reopen the store"),
            Self::Transport(e) => return write!(f,"transport failure ({e})"),
            Self::Http(n) => return write!(f,"HTTP {n}"),
        })
    }
}

pub struct ClientStore<'a> {
    deployment: Deployment<'a>,
    profile: Profile,
    storage: storage::Storage,
}

impl Deployment<'_> {
    fn binding(&self) -> Result<Hash> {
        let pins = self.pins()?;
        if self.directories.is_empty() {
            return Err(Error::Configuration);
        }
        let mut h = Sha512::default();
        h.update(b"AT client pins 1");
        h.update(Identity::from(self.log.0).as_bytes());
        h.update(&(self.threshold as u64).to_be_bytes());
        h.update(&(self.faults as u64).to_be_bytes());
        h.update(&(self.witnesses.len() as u64).to_be_bytes());
        for id in pins.witnesses().keys() {
            h.update(id.as_bytes());
        }
        for url in std::iter::once(self.log.1).chain(self.directories.iter().copied()) {
            url.parse::<actual_trash_https::Endpoint>()
                .map_err(|_| Error::Configuration)?;
            h.update(&(url.len() as u64).to_be_bytes());
            h.update(url.as_bytes());
        }
        Ok(h.finalize())
    }
}

impl Owner {
    pub fn restricted(&self) -> bool {
        self.pending > 0 || self.recovery || !self.unresolved.is_empty()
    }
}

#[derive(Debug)]
pub struct AuditReport {
    pub id: Identity,
    pub unknown: Vec<(u64, Hash)>,
    pub missing_receiver: bool,
    pub status: Status,
}

impl<'a> ClientStore<'a> {
    pub fn create(path: impl AsRef<Path>, deployment: Deployment<'a>) -> Result<Self> {
        let profile = Profile::default();
        let storage = Storage::create(path.as_ref(), deployment.binding()?, &profile)?;
        Ok(Self {
            deployment,
            storage,
            profile,
        })
    }

    pub fn open(path: impl AsRef<Path>, deployment: Deployment<'a>) -> Result<Self> {
        let (storage, profile) = Storage::open(path.as_ref(), &deployment)?;
        Ok(Self {
            deployment,
            storage,
            profile,
        })
    }

    pub(crate) fn check(&self) -> Result<()> {
        self.storage.acquire().map(drop)
    }

    fn update<T>(&mut self, change: impl FnOnce(&mut Profile) -> Result<T>) -> Result<T> {
        let _lock = self.storage.acquire()?;
        let mut next = self.profile.clone();
        let result = change(&mut next)?;
        self.storage.save(&next, None)?;
        self.profile = next;
        Ok(result)
    }

    pub fn contacts(&self) -> &BTreeMap<String, Identity> {
        &self.profile.names
    }
    pub fn contact(&self, id: Identity) -> Option<&Coverage> {
        self.profile.contacts.get(&id)
    }
    pub fn owners(&self) -> &BTreeMap<Identity, Owner> {
        &self.profile.owners
    }
    /// The first certificate retained for this identity.
    pub fn revocation(&self, id: Identity) -> Option<&[u8]> {
        Some(self.profile.revocations.get(&id)?.first()?)
    }
    /// Exact event hashes in order of retention, including explicit imports.
    pub fn revocation_hashes(&self, id: Identity) -> impl Iterator<Item = Hash> {
        self.profile
            .revocations
            .get(&id)
            .into_iter()
            .flatten()
            .map(|raw| leaf_hash(raw))
    }
    /// Retrieve the specific certificate for export or resubmission.
    pub fn revocation_by_hash(&self, id: Identity, hash: Hash) -> Option<&[u8]> {
        let certificates = self.profile.revocations.get(&id)?;
        certificates
            .iter()
            .find(|raw| leaf_hash(raw) == hash)
            .map(Vec::as_slice)
    }
    pub fn checkpoint(&self) -> Option<&[u8]> {
        self.profile.pin.certificate.as_deref()
    }

    pub fn pin_contact(&mut self, name: &str, id: Identity) -> Result<()> {
        if name.is_empty() || name.trim() != name || name.contains(char::is_control) {
            return Err(Error::InvalidNickname);
        }
        self.update(|p| {
            if p.names
                .insert(name.to_string(), id)
                .is_some_and(|prior| prior != id)
            {
                return Err(Error::ContactConflict);
            }
            p.contacts.entry(id).or_default();
            Ok(())
        })
    }

    pub fn remove_contact(&mut self, name: &str, id: Identity) -> Result<()> {
        self.update(|p| {
            if p.names.remove(name) != Some(id) {
                return Err(Error::ContactConflict);
            }
            if !p.names.values().any(|&n| n == id) {
                p.contacts.remove(&id);
            }
            Ok(())
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Confirmation {
    pub flags: Flags,
    pub current: bool,
    pub confirmed: bool,
}

impl ClientStore<'_> {
    pub fn publication(&self, id: Identity, hash: Hash) -> Result<Confirmation> {
        self.check()?;
        let owner = self.profile.owners.get(&id).ok_or(Error::UnknownOwner)?;
        let flags = owner.publications.get(&hash).copied().unwrap_or_default();
        let current = owner
            .audit
            .entry
            .as_ref()
            .is_some_and(|e| matches!(e.leaf.value,Value::Active{hash:h,..} if h==hash));
        let confirmed = current
            && flags.authorized
            && !owner.restricted()
            && self.revocation(id).is_none()
            && owner.audit.freshness.status == Some(Status::Verified);
        Ok(Confirmation {
            flags,
            current,
            confirmed,
        })
    }

    pub fn logged_revocation(&self, id: Identity) -> Option<Hash> {
        self.contact(id)
            .into_iter()
            .chain(self.owners().get(&id).map(|o| &o.audit))
            .find_map(|record| match record.entry.as_ref()?.leaf.value {
                Value::Revoked { hash, .. } => Some(hash),
                _ => None,
            })
    }
}

impl Owner {
    fn accepts_checkpoint(&self, size: u64) -> bool {
        self.audit.size.map_or(self.recovery, |n| n == size)
    }

    /// Public keys for all retained receiver secrets. Pending also
    /// includes keys not yet ruled out by a completed audit.
    pub fn receiver_keys(&self) -> impl Iterator<Item = (&Key, KeyUse)> {
        let current = self.audit.entry.as_ref().and_then(|e| e.key.as_deref());
        self.receivers.iter().map(move |r| {
            let usage = if Some(&*r.key) == current {
                KeyUse::Current
            } else if r.retired.is_some() {
                KeyUse::Retired
            } else {
                KeyUse::Pending
            };
            (r.key.as_ref(), usage)
        })
    }

    fn matches_audit(&self) -> bool {
        if self.restricted() {
            return false;
        }
        match self.audit.entry.as_ref().map(|e| e.leaf.value) {
            None => !self.authorized_encryption,
            Some(Value::Absent) => true,
            Some(Value::Active { hash, .. }) => {
                self.publications.get(&hash).is_some_and(|f| f.authorized)
            }
            Some(Value::Revoked { .. }) => false,
        }
    }
}

impl ClientStore<'_> {
    /// Local identities always resolve via the owner's completed audit.
    /// Retained timestamps alone supply no coverage during recovery.
    pub fn coverage(&self, id: Identity) -> Option<&Coverage> {
        match self.owners().get(&id) {
            Some(owner) => owner.audit.size.map(|_| &owner.audit),
            None => self.contact(id),
        }
    }

    /// Resolve a fingerprint in this view. File operations call this only
    /// after the applicable sender authentication checks have succeeded.
    pub fn resolve_sender(&self, id: Identity) -> Sender {
        if self.revocation(id).is_some() {
            Sender::Revoked
        } else if self
            .coverage(id)
            .is_some_and(|c| c.freshness.observed.is_some())
        {
            Sender::Valid
        } else {
            Sender::Unchecked
        }
    }

    pub(crate) fn signing_owner(&self, id: Identity, encrypt: bool) -> Result<&Owner> {
        if self.revocation(id).is_some() {
            return Err(Error::Revoked);
        }
        let owner = self.owners().get(&id).ok_or(Error::UnknownOwner)?;
        if !owner.matches_audit() || (encrypt && owner.audit.freshness.observed.is_none()) {
            return Err(Error::Restricted);
        }
        Ok(owner)
    }

    pub(crate) fn target(&self, id: Identity) -> Result<&Key> {
        fn active(c: &Coverage) -> Option<&Key> {
            c.entry.as_ref().and_then(|e| e.key.as_deref())
        }
        if self.owners().contains_key(&id) {
            let owner = self.signing_owner(id, true)?;
            let key = active(&owner.audit).ok_or(Error::MissingReceiver)?;
            if !owner.receivers.iter().any(|r| r.key.as_ref() == key) {
                return Err(Error::MissingReceiver);
            }
            return Ok(key);
        }
        match self.resolve_sender(id) {
            Sender::Unchecked => Err(Error::UncheckedContact(id)),
            Sender::Revoked => Err(Error::Revoked),
            Sender::Valid => self
                .contact(id)
                .and_then(active)
                .ok_or(Error::MissingReceiver),
        }
    }

    pub(crate) fn receiver_pairs(&self) -> Result<Vec<(Identity, DecapsulationKey1024)>> {
        let len = self.owners().values().map(|o| o.receivers.len()).sum();
        let mut keys = Vec::with_capacity(len);
        for (&id, owner) in self.owners() {
            for receiver in &owner.receivers {
                let secret =
                    DecapsulationKey1024::from_seed(&receiver.seed).map_err(|_| Error::Corrupt)?;
                keys.push((id, secret));
            }
        }
        Ok(keys)
    }
}
