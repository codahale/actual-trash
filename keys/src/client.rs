//! Offline key resolution and caller-driven freshening (KEYS.md §8).
//!
//! [Client::begin] authenticates a fetched log checkpoint. Supply direct witness
//! responses to [CrossCheck], fetch the requested hash tiles for [Checks], then
//! stream event tiles into [Ingestion]. Dropping any step aborts the attempt.
//! Store the resulting update atomically before acknowledging the commit.
//!
//! The caller owns contact names, secret keys, durable storage, transport and
//! the clock. Resolve a message sender only after authenticating the message
//! and before releasing any plaintext, metadata or range results.

mod backup;
mod freshen;
mod ingest;

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    EncapsulationKey1024, Event, Identity, Revocation, State, VerifyingKey87,
    checkpoint::{self, WitnessPolicy, WitnessedCheckpoint},
    tlog::{self, EventTile, Frontier, Hash, TILE_WIDTH},
};

pub use freshen::{Checks, CrossCheck, Reply, WitnessWarning};
pub use ingest::{Ingestion, OwnerUpdate, Report, Update};

/// A completed freshening, including outcomes that do not advance the clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    Verified,
    NotFresh(Reason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    NoWitnesses,
    WitnessShortfall,
    WitnessLag,
    BudgetDeferred,
    /// Updates are pending and this or a previous round observed witness lag.
    WitnessLagDeferred,
}

impl Freshness {
    fn witness_lag(self) -> bool {
        matches!(
            self,
            Self::NotFresh(Reason::WitnessLag | Reason::WitnessLagDeferred)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Checkpoint(checkpoint::Error),
    Log(tlog::Error),
    Event(crate::Error),
    RootMismatch,
    Unavailable,
    Incomplete,
    CommitFailed,
    UnknownOwner,
    InvalidBackup,
    AlreadyIngested,
    OwnStateMismatch,
    Unchecked,
    WitnessLag,
    Revoked,
    NoEncryptionKey,
    NoRecipients,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Checkpoint(e) => return e.fmt(f),
            Self::Log(e) => return e.fmt(f),
            Self::Event(e) => return e.fmt(f),
            Self::RootMismatch => "frontier does not match checkpoint",
            Self::Unavailable => "required log tiles unavailable",
            Self::Incomplete => "incomplete event stream",
            Self::CommitFailed => "client state commit failed",
            Self::UnknownOwner => "unknown local identity",
            Self::InvalidBackup => "invalid authorization backup or wrong log or identity",
            Self::AlreadyIngested => {
                "restore identities and authorizations before ingesting any log events"
            }
            Self::OwnStateMismatch => "local identity requires review",
            Self::Unchecked => "no verified initial sync",
            Self::WitnessLag => "a witness has a newer checkpoint",
            Self::Revoked => "identity revoked",
            Self::NoEncryptionKey => "no usable encryption key",
            Self::NoRecipients => "no recipients",
        })
    }
}

impl std::error::Error for Error {}

impl From<checkpoint::Error> for Error {
    fn from(e: checkpoint::Error) -> Self {
        Self::Checkpoint(e)
    }
}

impl From<tlog::Error> for Error {
    fn from(e: tlog::Error) -> Self {
        Self::Log(e)
    }
}

impl From<crate::Error> for Error {
    fn from(e: crate::Error) -> Self {
        Self::Event(e)
    }
}

/// Public material only. The caller retains the corresponding decapsulation
/// key from authorization through confirmation and any later retention period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub leaf_hash: Hash,
    pub ek: Option<Box<EncapsulationKey1024>>,
}

/// How a locally held receiver key relates to an owner's current state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUse {
    Active,
    Pending,
    Retired,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnIdentity {
    pub active: Option<Box<EncapsulationKey1024>>,
    pub pending: Option<Pending>,
    pub authorized: BTreeSet<Hash>,
    /// Log index to exact leaf hash, including conflicting publications.
    pub unreviewed: BTreeMap<u64, Hash>,
}

impl OwnIdentity {
    /// Classify a receiver key. A key matching neither the active nor the
    /// pending key counts as retired, even if it was never published.
    pub fn key_use(&self, ek: &EncapsulationKey1024) -> KeyUse {
        if self.active.as_deref() == Some(ek) {
            KeyUse::Active
        } else if self.pending.as_ref().and_then(|p| p.ek.as_deref()) == Some(ek) {
            KeyUse::Pending
        } else {
            KeyUse::Retired
        }
    }

    fn confirms(&self, state: Option<&State>) -> bool {
        matches!((&self.pending, state),
            (Some(p), Some(State::Active { ek, leaf_hash, .. }))
                if p.leaf_hash == *leaf_hash && p.ek == *ek)
    }

    fn matches(&self, state: Option<&State>) -> bool {
        self.unreviewed.is_empty()
            && (self.confirms(state)
                || match state {
                    None => self.active.is_none(),
                    Some(State::Active { ek, .. }) => *ek == self.active,
                    Some(State::Revoked) => false,
                })
    }
}

/// Trusted local records for one pinned configuration. Persist local changes
/// (imports, registration and review) along with the sync records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub checkpoint: Option<Vec<u8>>,
    pub frontier: Frontier,
    /// Disposable framed prefix of the last partial event tile. Empty on a miss.
    pub partial_tile: Vec<u8>,
    pub identities: BTreeMap<Identity, State>,
    pub imported: BTreeSet<Identity>,
    pub own: BTreeMap<Identity, OwnIdentity>,
    pub freshness: Option<Freshness>,
    pub last_verified_sync_time: Option<u64>,
}

impl Snapshot {
    // At the committed width resume skips every frame, checking the trailing
    // frontier roots without applying any event to the map or own-key audit.
    fn check_partial_tile(&self) -> Result<(), Error> {
        let size = self.frontier.size();
        let tile = EventTile::for_size(size, size / TILE_WIDTH as u64).ok_or(Error::Incomplete)?;
        let mut decoder = tile.resume(&self.frontier)?;
        decoder.feed(&self.partial_tile, |_| unreachable!())?;
        Ok(decoder.finish()?)
    }

    /// Time and threshold use the same units as [Ingestion::commit].
    pub fn is_stale(&self, now: u64, threshold: u64) -> bool {
        self.last_verified_sync_time
            .is_some_and(|then| now.saturating_sub(then) > threshold)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sender {
    Revoked,
    Unchecked,
    Valid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Contact<'a> {
    Revoked,
    Unchecked,
    NoEncryptionKey,
    Ready(&'a EncapsulationKey1024),
}

/// A single pinned log and its locally configured trusted witness set.
pub struct Client<'key> {
    log: &'key VerifyingKey87,
    policy: WitnessPolicy<'key>,
    state: Snapshot,
}

impl<'key> Client<'key> {
    pub fn new(log: &'key VerifyingKey87, policy: WitnessPolicy<'key>) -> Self {
        Self {
            log,
            policy,
            state: Snapshot::default(),
        }
    }

    /// Restore trusted application storage. Recheck the signed checkpoint and
    /// frontier. Only the caller can attest to the local map, history and clock.
    pub fn restore(
        log: &'key VerifyingKey87,
        policy: WitnessPolicy<'key>,
        mut state: Snapshot,
    ) -> Result<Self, Error> {
        if let Some(bytes) = &state.checkpoint {
            let cp = WitnessedCheckpoint::parse(bytes)?.verify(log, &policy, None)?;
            if cp.body().tree_size() != state.frontier.size()
                || *cp.body().root() != state.frontier.root()
            {
                return Err(Error::RootMismatch);
            }
        } else if state.frontier.size() != 0
            || !state.identities.is_empty()
            || state.last_verified_sync_time.is_some()
        {
            return Err(Error::Incomplete);
        }
        if !state.partial_tile.is_empty() && state.check_partial_tile().is_err() {
            state.partial_tile = Vec::new();
        }
        Ok(Self { log, policy, state })
    }

    pub fn snapshot(&self) -> &Snapshot {
        &self.state
    }

    /// The pinned log identity used in direct witness requests.
    pub fn log_id(&self) -> Identity {
        Identity::from(self.log)
    }

    /// The local policy against which the caller binds witness origins.
    pub fn policy(&self) -> &WitnessPolicy<'key> {
        &self.policy
    }

    /// Register an own identity without replacing its history if already known.
    /// Register existing identities before ingesting any events. Afterward
    /// only newly generated identities can safely start with no audit history.
    pub fn register_own(&mut self, id: Identity, active: Option<Box<EncapsulationKey1024>>) {
        self.state.own.entry(id).or_insert_with(|| OwnIdentity {
            active,
            ..Default::default()
        });
    }

    /// Persist authorization and pending key material before submitting a signed
    /// Publish. Keep all historical authorizations, including superseded ones.
    pub fn authorize_publish(
        &mut self,
        raw: &[u8],
        persist: impl FnOnce(Identity, &Pending) -> bool,
    ) -> Result<(), Error> {
        let event = Event::parse(raw)?;
        let id = event.identity();
        if event.is_revoke() {
            return Err(crate::Error::Malformed.into());
        }
        if self.is_revoked(id) {
            return Err(Error::Revoked);
        }
        let own = self.state.own.get_mut(&id).ok_or(Error::UnknownOwner)?;
        let State::Active { ek, leaf_hash, .. } =
            event.verify()?.transition(self.state.identities.get(&id))?
        else {
            unreachable!()
        };
        let pending = Pending { ek, leaf_hash };
        if !persist(id, &pending) {
            return Err(Error::CommitFailed);
        }
        own.authorized.insert(leaf_hash);
        own.pending = Some(pending);
        Ok(())
    }

    /// After durably discarding a pending receiver, stop retrying its
    /// publication. The event may already be logged, so retain its authorization.
    pub fn cancel_pending(&mut self, id: Identity) {
        if let Some(own) = self.state.own.get_mut(&id) {
            own.pending = None;
        }
    }

    /// Acknowledge only the specified alert. This does not authorize its hash.
    pub fn review(&mut self, id: Identity, index: u64) -> Option<Hash> {
        self.state.own.get_mut(&id)?.unreviewed.remove(&index)
    }

    pub fn import_revoke(&mut self, raw: &[u8]) -> Result<Identity, Error> {
        self.import_revoke_with(&Revocation::verify(raw)?, |_| true)
    }

    /// Persist the verified identity before making its revocation visible.
    pub fn import_revoke_with(
        &mut self,
        certificate: &Revocation<'_>,
        persist: impl FnOnce(Identity) -> bool,
    ) -> Result<Identity, Error> {
        let id = certificate.identity();
        if !persist(id) {
            return Err(Error::CommitFailed);
        }
        self.state.imported.insert(id);
        Ok(id)
    }

    /// Check both imported and logged revocations when building an automated
    /// receiver's acceptable sender set, independently of sync freshness.
    pub fn is_revoked(&self, id: Identity) -> bool {
        self.state.imported.contains(&id)
            || matches!(self.state.identities.get(&id), Some(State::Revoked))
    }

    /// Resolve any pinned identity, including a detached signer absent from the log.
    pub fn resolve_sender(&self, id: Identity) -> Sender {
        if self.is_revoked(id) {
            Sender::Revoked
        } else if self.state.checkpoint.is_none()
            || (self.policy.threshold() != 0 && self.state.last_verified_sync_time.is_none())
        {
            Sender::Unchecked
        } else {
            Sender::Valid
        }
    }

    pub fn contact(&self, id: Identity) -> Contact<'_> {
        match self.resolve_sender(id) {
            Sender::Revoked => Contact::Revoked,
            Sender::Unchecked => Contact::Unchecked,
            Sender::Valid => match self.state.identities.get(&id) {
                Some(State::Active { ek: Some(ek), .. }) => Contact::Ready(ek),
                _ => Contact::NoEncryptionKey,
            },
        }
    }

    /// Also the eligibility rule for detached signing (§8.3).
    pub fn own_state_matches(&self, id: Identity) -> bool {
        !self.is_revoked(id)
            && self
                .state
                .own
                .get(&id)
                .is_some_and(|own| own.matches(self.state.identities.get(&id)))
    }

    /// Resolve deduplicated encryption targets. The caller checks possession of
    /// the sender's active secret key for self-delivery and surfaces warnings
    /// from [Snapshot::freshness] and [Snapshot::is_stale].
    pub fn recipients(
        &self,
        sender: Identity,
        ids: impl IntoIterator<Item = Identity>,
        has_self_key: impl Fn(&EncapsulationKey1024) -> bool,
    ) -> Result<Vec<(Identity, &EncapsulationKey1024)>, Error> {
        match self.resolve_sender(sender) {
            Sender::Revoked => return Err(Error::Revoked),
            Sender::Unchecked => return Err(Error::Unchecked),
            Sender::Valid => {}
        }
        if !self.own_state_matches(sender) {
            return Err(Error::OwnStateMismatch);
        }
        if self.state.freshness.is_some_and(Freshness::witness_lag) {
            return Err(Error::WitnessLag);
        }
        let mut targets = BTreeMap::new();
        for id in ids {
            let ek = match self.contact(id) {
                Contact::Ready(ek) => ek,
                Contact::Revoked => return Err(Error::Revoked),
                Contact::Unchecked => return Err(Error::Unchecked),
                Contact::NoEncryptionKey => return Err(Error::NoEncryptionKey),
            };
            if id == sender
                && (self.state.own[&id].active.as_deref() != Some(ek) || !has_self_key(ek))
            {
                return Err(Error::NoEncryptionKey);
            }
            targets.insert(id, ek);
        }
        if targets.is_empty() {
            return Err(Error::NoRecipients);
        }
        Ok(targets.into_iter().collect())
    }
}
