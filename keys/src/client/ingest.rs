use std::collections::{BTreeMap, BTreeSet};

use super::{Client, Error, Freshness, Pending, Reason, Snapshot};
use crate::{
    Event, Identity, State,
    checkpoint::{CheckpointBody, Observations, WitnessedCheckpoint},
    tlog::{EventDecoder, EventTile, Frontier, Hash, TILE_WIDTH, leaf_hash},
};

/// Atomically replace the checkpoint, frontier and metadata and upsert only
/// the changed identity and own-key records. Retain imported revocations.
pub struct Update {
    pub checkpoint: Vec<u8>,
    pub frontier: Frontier,
    /// Replace the cached framed prefix, clearing it for an empty vector.
    /// No change when the checkpoint has not grown.
    pub partial_tile: Option<Vec<u8>>,
    pub identities: BTreeMap<Identity, State>,
    pub own: BTreeMap<Identity, OwnerUpdate>,
    pub freshness: Freshness,
    pub last_verified_sync_time: Option<u64>,
}

/// Changes to an existing owner. Preserve authorizations and earlier alerts.
#[derive(Default)]
pub struct OwnerUpdate {
    /// Make this pending publication active and clear pending, even when
    /// its encryption key is absent.
    pub promotion: Option<Pending>,
    /// Newly observed, unauthorized publications by log index.
    pub alerts: BTreeMap<u64, Hash>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Zero-based indices of malformed events and invalid transitions.
    pub invalid_entries: Vec<u64>,
    /// Owners with revocations, unexpected keys or unreviewed publications.
    pub own_alerts: BTreeSet<Identity>,
    /// Owners whose exact pending publication was confirmed.
    pub confirmed: BTreeSet<Identity>,
}

impl Update {
    fn entry(&mut self, old: &Snapshot, raw: &[u8]) -> Result<(), crate::Error> {
        let index = self.frontier.size();
        let hash = leaf_hash(raw);
        // The decoder is bounded by the exact tile width for the target size.
        self.frontier.append(hash).unwrap();
        let event = Event::parse(raw)?;
        let id = event.identity();
        let previous = self.identities.get(&id).or_else(|| old.identities.get(&id));
        let owner = old.own.get(&id).filter(|_| !event.is_revoke());
        if owner.is_none() {
            event.precheck(previous)?;
        }
        let verified = event.verify()?;
        if let Some(own) = owner
            && !own.authorized.contains(&hash)
        {
            self.own.entry(id).or_default().alerts.insert(index, hash);
        }
        let state = verified.transition(previous)?;
        self.identities.insert(id, state);
        Ok(())
    }

    fn audit(&mut self, old: &Snapshot, report: &mut Report) {
        for (&id, own) in &old.own {
            let state = self.identities.get(&id).or_else(|| old.identities.get(&id));
            if own.confirms(state) {
                self.own.entry(id).or_default().promotion = own.pending.clone();
                report.confirmed.insert(id);
            }
            if old.imported.contains(&id)
                || !own.matches(state)
                || self
                    .own
                    .get(&id)
                    .is_some_and(|change| !change.alerts.is_empty())
            {
                report.own_alerts.insert(id);
            }
        }
    }
}

/// Staged event replay. Feed each [Self::next_tile] in arbitrary fragments
/// and call [Self::finish_tile] at its exact end. [Self::commit] and
/// [Self::commit_with_snapshot] expose the staged changes only after
/// authenticating the entire prefix.
pub struct Ingestion<'a> {
    state: &'a mut Snapshot,
    target: CheckpointBody,
    observations: Observations,
    started: Option<u64>,
    tile: Option<EventTile>,
    decoder: Option<EventDecoder>,
    update: Update,
    report: Report,
}

impl Client<'_> {
    /// Verify the checkpoint against the committed prefix, then sample Unix time.
    /// Supply None when the clock cannot be trusted. Stale checkpoints can still
    /// deliver revocations and are re-evaluated at commit.
    pub fn begin(
        &mut self,
        bytes: &[u8],
        now: impl FnOnce() -> Option<u64>,
    ) -> Result<Ingestion<'_>, Error> {
        let state = &mut self.state;
        let previous = state
            .checkpoint
            .as_ref()
            .map(|_| CheckpointBody::from_frontier(self.log, &state.frontier));
        let verified =
            WitnessedCheckpoint::parse(bytes)?.verify(self.log, &self.policy, previous.as_ref())?;
        let target = verified.body();
        let tile = next(state.frontier.size(), target.tree_size());
        let observations = verified.observations;
        let started = if observations.k == 0 { None } else { now() };
        let update = Update {
            checkpoint: bytes.to_vec(),
            frontier: state.frontier.clone(),
            partial_tile: tile.map(|_| Vec::new()),
            identities: BTreeMap::new(),
            own: BTreeMap::new(),
            freshness: freshness(&observations, started, state.last_verified_sync_time).0,
            last_verified_sync_time: state.last_verified_sync_time,
        };
        Ok(Ingestion {
            state,
            target,
            observations,
            started,
            tile,
            decoder: None,
            update,
            report: Report::default(),
        })
    }
}

fn freshness(
    observations: &Observations,
    now: Option<u64>,
    minimum: Option<u64>,
) -> (Freshness, Option<u64>) {
    if observations.k == 0 {
        return (Freshness::NotFresh(Reason::NoWitnesses), None);
    }
    let Some(now) = now.filter(|&t| Some(t) >= minimum) else {
        return (Freshness::NotFresh(Reason::ClockError), None);
    };
    match observations.observed_at(now) {
        Some(t) => (Freshness::Verified, Some(t)),
        None => (Freshness::NotFresh(Reason::StaleCheckpoint), None),
    }
}

impl Ingestion<'_> {
    /// Initial assessment only. Always use the committed status after replay.
    pub fn initial_freshness(&self) -> Freshness {
        self.update.freshness
    }

    pub fn next_tile(&self) -> Option<EventTile> {
        self.tile
    }

    /// Byte offset to request for the starting tile, or zero for a full GET.
    pub fn cached_prefix_len(&self) -> usize {
        if self.tile.is_some()
            && self.decoder.is_none()
            && self.update.frontier.size() == self.state.frontier.size()
        {
            self.state.partial_tile.len()
        } else {
            0
        }
    }

    /// After accepting a partial response, replay the committed prefix before
    /// supplying the suffix to [Self::feed]. Skip this for a full response.
    pub fn feed_cached_prefix(&mut self) -> Result<(), Error> {
        if self.cached_prefix_len() == 0 {
            return Err(Error::Incomplete);
        }
        self.feed_fragment(None)
    }

    pub fn feed(&mut self, fragment: &[u8]) -> Result<(), Error> {
        self.feed_fragment(Some(fragment))
    }

    fn feed_fragment(&mut self, fragment: Option<&[u8]>) -> Result<(), Error> {
        let tile = self.tile.ok_or(Error::Incomplete)?;
        if self.decoder.is_none() {
            self.decoder = Some(tile.resume(&self.update.frontier)?);
        }
        let fragment = fragment.unwrap_or(&self.state.partial_tile);
        self.decoder.as_mut().unwrap().feed(fragment, |raw| {
            let index = self.update.frontier.size();
            if self.update.entry(self.state, raw).is_err() {
                self.report.invalid_entries.push(index);
            }
        })?;
        // Only the final tile can be partial. The decoder bounds its size
        // and rejects excess data before we retain any of this fragment.
        if tile.width() < TILE_WIDTH {
            self.update
                .partial_tile
                .as_mut()
                .unwrap()
                .extend_from_slice(fragment);
        }
        Ok(())
    }

    pub fn finish_tile(mut self) -> Result<Self, Error> {
        self.decoder.take().ok_or(Error::Incomplete)?.finish()?;
        self.tile = next(self.update.frontier.size(), self.target.tree_size());
        Ok(self)
    }

    /// Persist only the budget warning, discarding all staged findings.
    pub fn defer(self, persist: impl FnOnce(Freshness) -> bool) -> Result<Report, Error> {
        if self.tile.is_none() {
            return Err(Error::Incomplete);
        }
        let status = Freshness::NotFresh(Reason::BudgetDeferred);
        if !persist(status) {
            return Err(Error::CommitFailed);
        }
        self.state.freshness = Some(status);
        Ok(Report::default())
    }

    /// Supply the current local time. Persist the entire update in one
    /// transaction before returning true. Retain old secrets per local policy.
    pub fn commit(
        self,
        now: impl FnOnce() -> Option<u64>,
        persist: impl FnOnce(&Update) -> bool,
    ) -> Result<Report, Error> {
        self.commit_with_snapshot(now, |_, update| persist(update))
    }

    /// Like [Self::commit], also borrowing the previous snapshot so that
    /// storage can merge a complete view without copying the identity map.
    pub fn commit_with_snapshot(
        mut self,
        now: impl FnOnce() -> Option<u64>,
        persist: impl FnOnce(&Snapshot, &Update) -> bool,
    ) -> Result<Report, Error> {
        if self.tile.is_some() || self.update.frontier.size() != self.target.tree_size() {
            return Err(Error::Incomplete);
        }
        if self.update.frontier.root() != *self.target.root() {
            return Err(Error::RootMismatch);
        }
        self.update.audit(self.state, &mut self.report);
        let previous = self.state.last_verified_sync_time;
        let current = if self.observations.k == 0 {
            None
        } else {
            now()
        };
        let (status, observed) = freshness(
            &self.observations,
            self.started.and(current),
            previous.max(self.started),
        );
        self.update.freshness = status;
        self.update.last_verified_sync_time = previous.max(observed);
        if !persist(self.state, &self.update) {
            return Err(Error::CommitFailed);
        }
        self.state.checkpoint = Some(self.update.checkpoint);
        self.state.frontier = self.update.frontier;
        if let Some(bytes) = self.update.partial_tile {
            self.state.partial_tile = bytes;
        }
        if self.state.identities.is_empty() {
            // Initial sync already built the entire map during replay.
            self.state.identities = self.update.identities;
        } else {
            self.state.identities.extend(self.update.identities);
        }
        for (id, change) in self.update.own {
            let own = self.state.own.get_mut(&id).expect("registered owner");
            if let Some(promotion) = change.promotion {
                own.active = promotion.ek;
                own.pending = None;
            }
            own.unreviewed.extend(change.alerts);
        }
        self.state.freshness = Some(self.update.freshness);
        self.state.last_verified_sync_time = self.update.last_verified_sync_time;
        Ok(self.report)
    }
}

fn next(size: u64, target: u64) -> Option<EventTile> {
    if size == target {
        None
    } else {
        EventTile::for_size(target, size / TILE_WIDTH as u64)
    }
}
