mod audit;
mod journal;
pub use audit::{Replay, Report, audit_log};

use crate::{
    Error, Result,
    admission::{Charge, Quota},
    persist,
};
use actual_trash_keys::{
    Event, Identity, State, VerifyingKey87,
    checkpoint::{SIGNED_SIZE, Signature, WitnessPolicy},
    log::{
        self, Append, Publication, Publisher, Read, Submission, Tile,
        admission::{Class, Limits},
    },
    tlog::{Frontier, Hash, HashTile, MAX_TILE_LEVEL, TILE_WIDTH},
};
use journal::{CHECKPOINT, COSIGNATURE, EVENT, Frame, Journal};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::sync::Notify;

#[derive(Default)]
struct Index {
    head: Frontier,
    identities: BTreeMap<Identity, State>,
    hashes: [Vec<Hash>; MAX_TILE_LEVEL as usize + 1],
    frames: Vec<Frame>,
    quota: Quota,
    published: Option<Vec<u8>>,
    pending: Option<Vec<u8>>,
}

impl Index {
    fn snapshot(&self) -> Publication<'_> {
        Publication {
            published: self.published.as_deref(),
            pending: self.pending.as_deref(),
        }
    }

    fn save(&mut self, new: Publication<'_>) {
        if new.published != self.published.as_deref() {
            self.published = new.published.map(<[u8]>::to_vec);
        }
        self.pending = new.pending.map(<[u8]>::to_vec);
    }

    // Live admission persists the charge and event together. Replay validates
    // the stored charge instead. Only a successful decision advances the index.
    fn admit(
        &mut self,
        submission: Submission<'_>,
        offset: u64,
        decide: impl FnOnce(&Quota, Class, &Append<'_>) -> Result<Charge>,
    ) -> Result<Vec<(HashTile, Hash)>> {
        let current = self.identities.get(&submission.identity());
        let append = submission.stage(&self.head, current)?;
        let class = Class::classify(matches!(append.state, State::Revoked), current);
        let frame = Frame::new(offset, append.raw.len())?;
        let charge = decide(&self.quota, class, &append)?;
        self.quota.apply(&charge, append.id);
        self.frames.push(frame);
        for (tile, hash) in &append.hashes {
            self.hashes[tile.level() as usize].push(*hash);
        }
        self.identities.insert(append.id, append.state);
        self.head = append.frontier;
        Ok(append.hashes)
    }

    fn hashes(&self, tile: HashTile) -> Option<&[u8]> {
        let start = usize::try_from(tile.index())
            .ok()?
            .checked_mul(TILE_WIDTH)?;
        let hashes =
            self.hashes[tile.level() as usize].get(start..start.checked_add(tile.width())?)?;
        Some(hashes.as_flattened())
    }
}

struct Store {
    journal: Journal,
    index: Index,
}

pub(crate) struct Shared {
    inner: Mutex<Store>,
    pub failed: Notify,
}

/// A single writer for a local journal. Clones share its lock and committed state.
#[derive(Clone)]
pub struct LogStore<'a> {
    pub(crate) shared: Arc<Shared>,
    pub(crate) log: &'a VerifyingKey87,
    pub(crate) policy: WitnessPolicy<'a>,
}

pub(crate) struct Round {
    pub size: u64,
    pub renewal: bool,
    pub witnesses: Vec<Identity>,
    pub request: Vec<u8>,
}

fn binding(log: &VerifyingKey87, policy: &WitnessPolicy<'_>) -> Vec<u8> {
    let mut bytes = Identity::from(log).as_bytes().to_vec();
    bytes.extend_from_slice(&(policy.threshold() as u64).to_be_bytes());
    bytes.extend_from_slice(&(policy.faults() as u64).to_be_bytes());
    for id in policy.witness_ids() {
        bytes.extend_from_slice(id.as_bytes());
    }
    bytes
}

impl<'a> LogStore<'a> {
    /// Provision a new log. Never overwrite an existing file.
    pub fn create(
        path: impl AsRef<Path>,
        log: &'a VerifyingKey87,
        policy: WitnessPolicy<'a>,
    ) -> Result<Self> {
        Self::load(path.as_ref(), log, policy, true)
    }

    /// Acquire exclusive writer ownership, verify the history and repair an interrupted append.
    pub fn open(
        path: impl AsRef<Path>,
        log: &'a VerifyingKey87,
        policy: WitnessPolicy<'a>,
    ) -> Result<Self> {
        Self::load(path.as_ref(), log, policy, false)
    }

    fn load(
        path: &Path,
        log: &'a VerifyingKey87,
        policy: WitnessPolicy<'a>,
        create: bool,
    ) -> Result<Self> {
        let mut replay = audit::Replay::new(log, policy.clone(), None)?;
        let journal = Journal::open(path, &binding(log, &policy), create, |at, tag, bytes| {
            replay.push(at, tag, bytes)
        })?;
        let index = replay.finish();
        Ok(Self {
            shared: Arc::new(Shared {
                inner: Mutex::new(Store { journal, index }),
                failed: Notify::new(),
            }),
            log,
            policy,
        })
    }

    pub fn frontier(&self) -> Result<Frontier> {
        Ok(self.shared.lock()?.index.head.clone())
    }

    pub fn identity(&self, id: Identity) -> Result<Option<State>> {
        self.shared.identity(id)
    }

    /// Precheck against a snapshot, then verify outside the append lock.
    pub fn prepare<'b>(&self, raw: &'b [u8]) -> Result<Submission<'b>> {
        let event = Event::parse(raw).map_err(log::Error::Event)?;
        let existing = self.identity(event.identity())?;
        Ok(Submission::from_event(event, existing.as_ref())?)
    }

    pub fn commit(&mut self, submission: Submission<'_>) -> Result<()> {
        self.commit_limited(submission, Limits::default(), || 0)
    }

    /// Recheck and charge under the same lock that serializes appends.
    pub fn commit_limited(
        &mut self,
        submission: Submission<'_>,
        limits: Limits,
        now: impl FnOnce() -> u64,
    ) -> Result<()> {
        self.shared.commit_limited(submission, limits, now)
    }

    pub fn submit(&mut self, raw: &[u8]) -> Result<()> {
        self.commit(self.prepare(raw)?)
    }

    /// Read only committed prefixes. Publication records never enter event tiles.
    pub fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.shared.get(path)
    }

    fn restore(&self, index: &Index) -> Result<Publisher<'a>> {
        Publisher::restore(self.log, self.policy.clone(), index.snapshot())
            .map_err(|_| Error::Corrupt)
    }

    pub fn publisher(&self) -> Result<Publisher<'a>> {
        self.restore(&self.shared.lock()?.index)
    }

    fn round(&self) -> Result<(Frontier, Publisher<'a>)> {
        let store = self.shared.lock()?;
        Ok((store.index.head.clone(), self.restore(&store.index)?))
    }

    /// Freeze a prefix without holding the lock over the signing callback.
    /// Only a competing publication can make this attempt stale.
    pub fn begin(&mut self, sign: impl FnOnce(&[u8], &[u8]) -> Option<Signature>) -> Result<bool> {
        let (head, mut publisher) = self.round()?;
        self.sign(&head, &mut publisher, sign)
    }

    fn sign(
        &self,
        head: &Frontier,
        publisher: &mut Publisher<'a>,
        sign: impl FnOnce(&[u8], &[u8]) -> Option<Signature>,
    ) -> Result<bool> {
        let request = publisher.begin(head)?;
        let signature = sign(request.message(), request.context()).ok_or(Error::Signing)?;
        let body = request.message().to_vec();
        let mut store = self.shared.lock()?;
        persist(|saved| {
            request.commit(&signature, |old, new| {
                // A concurrent renewal changes only the witness entries. Keep
                // them while freezing the next pending checkpoint.
                let live = store.index.snapshot();
                if old.pending != live.pending
                    || old.published.map(|p| &p[..SIGNED_SIZE])
                        != live.published.map(|p| &p[..SIGNED_SIZE])
                {
                    return saved(Err(Error::Stale));
                }
                saved(
                    self.shared
                        .io(&mut store.journal, |journal| {
                            journal.append(CHECKPOINT, &body, &signature)
                        })
                        .map(|()| {
                            if let Some(pending) = new.pending {
                                store.index.pending = Some(pending.to_vec());
                            } else {
                                store.index.save(new);
                            }
                        }),
                )
            })
        })
    }

    pub(crate) fn start_or_resume(
        &mut self,
        renew: bool,
        sign: impl FnOnce(&[u8], &[u8]) -> Option<Signature>,
    ) -> Result<Option<Round>> {
        let (head, mut publisher) = self.round()?;
        if publisher.pending().is_none()
            && publisher
                .published()
                .is_some_and(|cp| cp.tree_size() == head.size())
        {
            if !renew || self.policy.threshold() == 0 {
                return Err(log::Error::NoGrowth.into());
            }
            return Ok(Some(Round {
                size: head.size(),
                renewal: true,
                witnesses: self.policy.witness_ids().collect(),
                request: publisher.renewal_request(None, |_| None)?,
            }));
        }
        if publisher.pending().is_none() && self.sign(&head, &mut publisher, sign)? {
            return Ok(None);
        }
        Ok(Some(Round {
            size: publisher.pending().unwrap().tree_size(),
            renewal: false,
            witnesses: publisher.outstanding().collect(),
            request: publisher.initial_request()?,
        }))
    }

    pub fn request(&self, id: Identity, stale: Option<&[u8]>) -> Result<Vec<u8>> {
        let store = self.shared.lock()?;
        let publisher = self.restore(&store.index)?;
        Ok(publisher.request(id, stale, |t| store.index.hashes(t))?)
    }

    /// Another reply may have completed publication while this witness
    /// was returning a size hint. Never retry against a different body.
    pub(crate) fn retry_cosign(&self, id: Identity, target: u64, old: [u8; 8]) -> Result<Vec<u8>> {
        let store = self.shared.lock()?;
        let publisher = self.restore(&store.index)?;
        let lookup = |t| store.index.hashes(t);
        if let Some(pending) = publisher.pending() {
            if pending.tree_size() != target {
                return Err(Error::Stale);
            }
            return Ok(publisher.request(id, Some(&old), lookup)?);
        }
        if publisher
            .published()
            .is_none_or(|body| body.tree_size() != target)
        {
            return Err(Error::Stale);
        }
        Ok(publisher.renewal_request(Some(old), lookup)?)
    }

    /// The journal retains the original quorum. On restart the publisher
    /// immediately refreshes this in-memory copy even on an idle tree.
    pub fn renew(&mut self, id: Identity, reply: &[u8]) -> Result<bool> {
        let mut store = self.shared.lock()?;
        let mut publisher = self.restore(&store.index)?;
        if !publisher.renew(id, reply)? {
            return Ok(false);
        }
        store.index.save(publisher.snapshot());
        Ok(true)
    }

    pub fn accept(&mut self, id: Identity, signature: &[u8]) -> Result<bool> {
        let mut store = self.shared.lock()?;
        let mut publisher = self.restore(&store.index)?;
        persist(|saved| {
            publisher.accept(id, signature, |_, new| {
                saved(
                    self.shared
                        .io(&mut store.journal, |journal| {
                            journal.append(COSIGNATURE, id.as_bytes(), signature)
                        })
                        .map(|()| store.index.save(new)),
                )
            })
        })
    }
}

impl Shared {
    fn lock(&self) -> Result<MutexGuard<'_, Store>> {
        match self.inner.lock() {
            Ok(store) if !store.journal.failed => Ok(store),
            _ => {
                self.failed.notify_one();
                Err(Error::JournalStopped)
            }
        }
    }

    fn io<T>(
        &self,
        journal: &mut Journal,
        op: impl FnOnce(&mut Journal) -> Result<T>,
    ) -> Result<T> {
        op(journal).inspect_err(|_| {
            journal.failed = true;
            self.failed.notify_one();
        })
    }

    pub fn identity(&self, id: Identity) -> Result<Option<State>> {
        Ok(self.lock()?.index.identities.get(&id).cloned())
    }

    pub fn commit_limited(
        &self,
        submission: Submission<'_>,
        limits: Limits,
        now: impl FnOnce() -> u64,
    ) -> Result<()> {
        let mut store = self.lock()?;
        let Store { journal, index } = &mut *store;
        index.admit(submission, journal.cursor.end, |quota, class, append| {
            let charge = quota.charge(limits, class, append.id, now)?;
            self.io(journal, |j| j.append_event(&charge, append.raw))?;
            Ok(charge)
        })?;
        Ok(())
    }

    pub fn get(&self, path: &str) -> Result<Vec<u8>> {
        let mut store = self.lock()?;
        let Store { journal, index } = &mut *store;
        match Read::parse(path, index.head.size())? {
            Read::Checkpoint => index.published.clone().ok_or(log::Error::NotFound.into()),
            Read::Prefix {
                tile: Tile::Hash(tile),
                width,
            } => Ok(index.hashes(tile).ok_or(Error::Corrupt)?[..width * 64].to_vec()),
            Read::Prefix {
                tile: Tile::Events(tile),
                width,
            } => {
                let start = tile.index() as usize * TILE_WIDTH;
                let range = start..start + width;
                self.io(journal, |j| {
                    j.read_tile(&index.frames[range.clone()], &index.hashes[0][range])
                })
            }
        }
    }
}
