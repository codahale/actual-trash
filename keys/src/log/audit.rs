//! Replay a log from genesis using only public keys and one frame at a time.
//! Check each emitted hash against storage and compare the final identity
//! map with the entire stored index. Discard the replay on any failure.

use super::{Publication, Publisher};
use crate::{
    Event, Identity, State, VerifyingKey87,
    checkpoint::{self, CheckpointBody, WitnessPolicy, WitnessedCheckpoint},
    leaf_hash,
    tlog::{self, Frontier, Hash, HashTile, MAX_TILE_ENTRY_SIZE},
};
use std::{collections::BTreeMap, fmt};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Publication(&'static str, super::Error),
    Retained(checkpoint::Error),
    Rollback {
        retained: u64,
        published: Option<u64>,
    },
    Event {
        index: u64,
        cause: super::Error,
    },
    Root {
        record: &'static str,
        size: u64,
    },
    Ahead {
        record: &'static str,
        size: u64,
        head: u64,
    },
    Frontier {
        replayed: u64,
        stored: u64,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Publication(record, e) => write!(f, "{record} ({e})"),
            Self::Retained(e) => write!(f, "retained checkpoint ({e})"),
            Self::Rollback {
                retained,
                published,
            } => {
                write!(f, "publication rollback, retained size {retained}, ")?;
                match published {
                    Some(size) => write!(f, "published size {size}"),
                    None => f.write_str("missing published checkpoint"),
                }
            }
            Self::Event { index, cause } => write!(f, "event {index} ({cause})"),
            Self::Root { record, size } => {
                write!(f, "{record} checkpoint root mismatch at size {size}")
            }
            Self::Ahead { record, size, head } => {
                write!(f, "{record} checkpoint size {size} exceeds head {head}")
            }
            Self::Frontier { replayed, stored } => write!(
                f,
                "frontier mismatch at size {replayed} (stored size {stored})"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// The full committed head may extend beyond both publication records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub size: u64,
    pub root: Hash,
    pub active: usize,
    pub revoked: usize,
    pub published: Option<u64>,
    pub pending: Option<u64>,
    pub retained: Option<u64>,
}

pub struct Auditor {
    frontier: Frontier,
    identities: BTreeMap<Identity, State>,
    published: Option<CheckpointBody>,
    pending: Option<CheckpointBody>,
    retained: Option<CheckpointBody>,
}

impl Auditor {
    /// Authenticate both saved rounds, including any partial witness set.
    /// An independently retained /checkpoint establishes a lower bound on
    /// publication even if newer events are already present in storage.
    pub fn new(
        log: &VerifyingKey87,
        policy: WitnessPolicy<'_>,
        saved: Publication<'_>,
        retained: Option<&[u8]>,
    ) -> Result<Self, Error> {
        policy
            .check_log(log)
            .map_err(|e| Error::Publication("log policy", e.into()))?;
        let retained = retained
            .map(|bytes| {
                Ok(WitnessedCheckpoint::parse(bytes)?
                    .verify(log, &policy, None)?
                    .body())
            })
            .transpose()
            .map_err(Error::Retained)?;
        let publisher = Publisher::restore_records(log, policy, saved)
            .map_err(|(record, e)| Error::Publication(record, e))?;
        let published = publisher.published();
        if let Some(body) = retained
            && published.is_none_or(|p| p.tree_size() < body.tree_size())
        {
            return Err(Error::Rollback {
                retained: body.tree_size(),
                published: published.map(|p| p.tree_size()),
            });
        }
        let audit = Self {
            frontier: Frontier::default(),
            identities: BTreeMap::new(),
            published,
            pending: publisher.pending(),
            retained,
        };
        audit.check_prefix(&audit.frontier)?;
        Ok(audit)
    }

    fn checkpoints(&self) -> impl Iterator<Item = (&'static str, CheckpointBody)> {
        [
            ("published", self.published),
            ("pending", self.pending),
            ("retained", self.retained),
        ]
        .into_iter()
        .filter_map(|(name, body)| Some((name, body?)))
    }

    fn check_prefix(&self, frontier: &Frontier) -> Result<(), Error> {
        let size = frontier.size();
        for (record, body) in self.checkpoints() {
            if body.tree_size() == size && *body.root() != frontier.root() {
                return Err(Error::Root { record, size });
            }
        }
        Ok(())
    }

    /// Verify exactly one length-prefixed event. Each returned tile's width
    /// identifies the one-based slot that must contain the accompanying hash.
    pub fn push(&mut self, frame: &[u8]) -> Result<Vec<(HashTile, Hash)>, Error> {
        let index = self.frontier.size();
        let at = |cause| Error::Event { index, cause };
        let (_, raw) = frame
            .split_first_chunk()
            .filter(|(len, raw)| {
                raw.len() <= MAX_TILE_ENTRY_SIZE && u32::from_be_bytes(**len) as usize == raw.len()
            })
            .ok_or_else(|| at(tlog::Error::InvalidTile.into()))?;
        let event = Event::parse(raw).map_err(|e| at(e.into()))?;
        let id = event.identity();
        let state = event
            .verify()
            .and_then(|verified| verified.transition(self.identities.get(&id)))
            .map_err(|e| at(e.into()))?;
        let leaf = match &state {
            State::Active { leaf_hash, .. } => *leaf_hash,
            State::Revoked => leaf_hash(raw),
        };
        let mut frontier = self.frontier.clone();
        let mut hashes = Vec::new();
        frontier
            .append_with(leaf, |t, h| hashes.push((t, h)))
            .map_err(|e| at(e.into()))?;
        self.check_prefix(&frontier)?;
        self.identities.insert(id, state);
        self.frontier = frontier;
        Ok(hashes)
    }

    /// Compare all entries, including revocations, with the stored index.
    pub fn identities(&self) -> &BTreeMap<Identity, State> {
        &self.identities
    }

    /// Require exact equality of the reconstructed and saved compact frontiers.
    pub fn finish(self, stored: &Frontier) -> Result<Report, Error> {
        let size = self.frontier.size();
        for (record, body) in self.checkpoints() {
            if body.tree_size() > size {
                return Err(Error::Ahead {
                    record,
                    size: body.tree_size(),
                    head: size,
                });
            }
        }
        if self.frontier != *stored {
            return Err(Error::Frontier {
                replayed: size,
                stored: stored.size(),
            });
        }
        let revoked = self
            .identities
            .values()
            .filter(|s| matches!(s, State::Revoked))
            .count();
        Ok(Report {
            size,
            root: self.frontier.root(),
            active: self.identities.len() - revoked,
            revoked,
            published: self.published.map(|b| b.tree_size()),
            pending: self.pending.map(|b| b.tree_size()),
            retained: self.retained.map(|b| b.tree_size()),
        })
    }
}
