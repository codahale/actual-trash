//! Log admission, immutable tile reads and checkpoint publication (KEYS.md §7).
//!
//! The caller owns the append lock, transactional storage and signers. Keep
//! the append and publication records separate. An append can proceed while
//! witnesses are signing a previously committed prefix. After an uncertain
//! commit, reload durable state before processing another update.
//!
//! For POST /submit/event, call [Submission::prepare] before acquiring the
//! append lock. Re-read the identity and frontier under the lock and call
//! [Submission::commit]. A successful append is still awaiting inclusion
//! in a published checkpoint. Start or resume a [Publisher] independently
//! and serve [Read] requests against committed snapshots.

pub mod admission;
pub mod audit;
mod publication;
mod read;

pub use publication::{CosignPlan, Publication, Publisher, Signing};
pub use read::{Read, Tile};

use crate::{
    Event, Identity, State, VerifiedEvent, checkpoint, leaf_hash,
    tlog::{self, EventTile, Frontier, Hash, HashTile, TILE_WIDTH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Conflicts correspond to 409. Other event errors correspond to 400.
    Event(crate::Error),
    Log(tlog::Error),
    Checkpoint(checkpoint::Error),
    MalformedPath,
    NotFound,
    CommitFailed,
    RoundInProgress,
    NoPendingRound,
    NoGrowth,
    UnknownWitness,
    InvalidPublication,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Event(e) => return e.fmt(f),
            Self::Log(e) => return e.fmt(f),
            Self::Checkpoint(e) => return e.fmt(f),
            Self::MalformedPath => "malformed log path",
            Self::NotFound => "unavailable log resource",
            Self::CommitFailed => "log commit failed",
            Self::RoundInProgress => "finish the pending checkpoint first",
            Self::NoPendingRound => "no pending checkpoint",
            Self::NoGrowth => "checkpoint already published",
            Self::UnknownWitness => "unconfigured witness",
            Self::InvalidPublication => "inconsistent publication records",
        })
    }
}

impl std::error::Error for Error {}

impl From<crate::Error> for Error {
    fn from(e: crate::Error) -> Self {
        Self::Event(e)
    }
}

impl From<tlog::Error> for Error {
    fn from(e: tlog::Error) -> Self {
        Self::Log(e)
    }
}

impl From<checkpoint::Error> for Error {
    fn from(e: checkpoint::Error) -> Self {
        Self::Checkpoint(e)
    }
}

/// A standalone-verified event that still requires an admission decision.
#[must_use]
pub struct Submission<'a> {
    raw: &'a [u8],
    id: Identity,
    verified: VerifiedEvent<'a>,
}

/// Write all fields in one transaction. The event frame and each hash are
/// increments to the indicated tiles, whose widths include the new entry.
pub struct Append {
    pub id: Identity,
    pub state: State,
    pub tile: EventTile,
    pub frame: Vec<u8>,
    pub hashes: Vec<(HashTile, Hash)>,
    pub frontier: Frontier,
}

impl<'a> Submission<'a> {
    /// Parse before lookup, then reject obvious conflicts before signature
    /// verification. The lookup may use an earlier snapshot (§7.3).
    pub fn prepare<'s>(
        raw: &'a [u8],
        lookup: impl FnOnce(Identity) -> Option<&'s State>,
    ) -> Result<Self, Error> {
        let event = Event::parse(raw)?;
        Self::from_event(event, lookup(event.identity()))
    }

    /// Prepare a parsed event after a fallible lookup of its current state.
    pub fn from_event(event: Event<'a>, current: Option<&State>) -> Result<Self, Error> {
        event.precheck(current)?;
        Ok(Self {
            raw: event.as_bytes(),
            id: event.identity(),
            verified: event.verify()?,
        })
    }

    pub fn identity(&self) -> Identity {
        self.id
    }

    /// Under the append lock, supply the current frontier and current record
    /// for [Self::identity]. Check that storage still has the expected frontier
    /// in the transaction and return true only after committing the entire
    /// append. A failed write leaves the caller's frontier unchanged.
    pub fn commit(
        self,
        frontier: &mut Frontier,
        current: Option<&State>,
        persist: impl FnOnce(&Frontier, &Append) -> bool,
    ) -> Result<(), Error> {
        let state = self.verified.transition(current)?;
        let leaf = match &state {
            State::Active { leaf_hash, .. } => *leaf_hash,
            State::Revoked => leaf_hash(self.raw),
        };
        let mut next = frontier.clone();
        let mut hashes = Vec::new();
        next.append_with(leaf, |tile, hash| hashes.push((tile, hash)))?;
        let tile = EventTile::for_size(next.size(), frontier.size() / TILE_WIDTH as u64).unwrap();
        let mut frame = Vec::with_capacity(4 + self.raw.len());
        frame.extend_from_slice(&(self.raw.len() as u32).to_be_bytes());
        frame.extend_from_slice(self.raw);
        let append = Append {
            id: self.id,
            state,
            tile,
            frame,
            hashes,
            frontier: next,
        };
        if !persist(frontier, &append) {
            return Err(Error::CommitFailed);
        }
        *frontier = append.frontier;
        Ok(())
    }
}
