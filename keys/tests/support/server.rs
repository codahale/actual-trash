//! Transactional in-memory log and protocol scenarios shared with cargo-fuzz.
use super::{
    HISTORY, NAMES, allowed,
    checkpoints::{DATA, VECTORS},
    client::witness,
    log::Log,
};
use actual_trash_keys::{
    Error as EventError, Identity, State,
    checkpoint::{self, Signature, WitnessPolicy, WitnessedCheckpoint},
    log::{Append, Error, Publication, Publisher, Read, Submission, Tile},
    tlog::{self, Frontier, HashTile},
};
use std::{collections::BTreeMap, sync::LazyLock};

/// Supply the tile from the same snapshot used to parse the request.
/// Missing or corrupt storage for a committed tile is an internal error.
pub fn serve<'a>(
    read: Read,
    publisher: &'a Publisher<'_>,
    lookup: impl FnOnce(Tile) -> Option<&'a [u8]>,
) -> Result<&'a [u8], Error> {
    let Read::Prefix { tile, width } = read else {
        return publisher.snapshot().published.ok_or(Error::NotFound);
    };
    let bytes = lookup(tile).ok_or(tlog::Error::InvalidTile)?;
    Ok(match tile {
        Tile::Hash(t) => t.prefix(bytes, width)?,
        Tile::Events(t) => t.prefix(bytes, width)?,
    })
}

/// Keep complete tiles for comparison with journal-backed prefix reads.
#[derive(Default)]
pub struct Store {
    pub frontier: Frontier,
    pub identities: BTreeMap<Identity, State>,
    events: BTreeMap<u64, Vec<u8>>,
    hashes: BTreeMap<(u64, u64), Vec<u8>>,
}

impl Store {
    pub fn submit(&mut self, raw: &[u8]) -> Result<(), Error> {
        let submission = Submission::prepare(raw, |id| self.identities.get(&id))?;
        self.commit(submission, true)
    }

    pub fn commit(&mut self, submission: Submission<'_>, success: bool) -> Result<(), Error> {
        let current = self.identities.get(&submission.identity());
        let old = self.frontier.clone();
        let append = submission.stage(&old, current)?;
        if !success {
            return Err(Error::CommitFailed);
        }
        self.replace(&old, append)
    }

    pub fn replace(&mut self, old: &Frontier, append: Append<'_>) -> Result<(), Error> {
        if *old != self.frontier {
            return Err(Error::CommitFailed);
        }
        assert_eq!(append.frontier.size(), old.size() + 1);
        assert_eq!(append.tile.index(), old.size() / 256);
        assert_eq!(append.tile.width(), (old.size() % 256) as usize + 1);
        let frames = self.events.entry(append.tile.index()).or_default();
        frames.extend_from_slice(&(append.raw.len() as u32).to_be_bytes());
        frames.extend_from_slice(append.raw);
        for &(tile, hash) in &append.hashes {
            let bytes = self.hashes.entry((tile.level(), tile.index())).or_default();
            assert_eq!(tile.width(), bytes.len() / 64 + 1);
            bytes.extend_from_slice(&hash);
        }
        self.identities.insert(append.id, append.state);
        self.frontier = append.frontier;
        Ok(())
    }

    pub fn get<'a>(&'a self, publisher: &'a Publisher<'_>, path: &str) -> Result<&'a [u8], Error> {
        serve(
            Read::parse(path, self.frontier.size())?,
            publisher,
            |tile| match tile {
                Tile::Hash(t) => self.hashes.get(&(t.level(), t.index())).map(Vec::as_slice),
                Tile::Events(t) => self.events.get(&t.index()).map(Vec::as_slice),
            },
        )
    }

    pub fn hash_tile(&self, t: HashTile) -> Option<&[u8]> {
        let current = HashTile::for_size(self.frontier.size(), t.level(), t.index())?;
        current
            .prefix(self.hashes.get(&(t.level(), t.index()))?, t.width())
            .ok()
    }
}

/// Expected publication state across restarts, independent of the on-disk format.
#[derive(Default)]
pub struct SavedPublication {
    pub published: Option<Vec<u8>>,
    pub pending: Option<Vec<u8>>,
}

impl SavedPublication {
    pub fn snapshot(&self) -> Publication<'_> {
        Publication {
            published: self.published.as_deref(),
            pending: self.pending.as_deref(),
        }
    }

    pub fn replace(&mut self, old: Publication<'_>, new: Publication<'_>) -> bool {
        if old != self.snapshot() {
            return false;
        }
        self.published = new.published.map(<[u8]>::to_vec);
        self.pending = new.pending.map(<[u8]>::to_vec);
        true
    }

    pub fn recover(&self) -> Publisher<'static> {
        Publisher::restore(&DATA.log, policy(), self.snapshot()).unwrap()
    }
}

pub fn policy() -> WitnessPolicy<'static> {
    WitnessPolicy::new(&DATA.keys, 2, 0).unwrap()
}

/// Low nibble selects a history entry. Upper bits cause signature damage,
/// failed commits, a stale precheck at genesis, or a framing error.
pub fn check_admission(ops: &[u8]) {
    let mut store = Store::default();
    let mut reference = Log::default();
    let mut last = None;
    for &op in ops {
        let index = usize::from(op & 15) % HISTORY.len();
        let name = NAMES[index];
        let mut raw = HISTORY[index].clone();
        if op & 16 != 0 {
            *raw.last_mut().unwrap() ^= 1;
        }
        if op & 128 != 0 {
            if op & 1 == 0 {
                raw.push(0);
            } else {
                raw.pop();
            }
        }
        let stale = op & 64 != 0;
        let mut looked_up = false;
        let prepared = Submission::prepare(&raw, |id| {
            looked_up = true;
            if stale {
                None
            } else {
                store.identities.get(&id)
            }
        });
        assert_eq!(looked_up, op & 128 == 0);
        let expected = if op & 128 != 0 {
            Err(Error::Event(EventError::Malformed))
        } else if !allowed(name, if stale { None } else { last }) {
            Err(Error::Event(EventError::Conflict))
        } else if op & 16 != 0 {
            Err(Error::Event(EventError::InvalidSignature))
        } else if !allowed(name, last) {
            Err(Error::Event(EventError::Conflict))
        } else if op & 32 != 0 {
            Err(Error::CommitFailed)
        } else {
            reference.append(&raw);
            last = Some(name);
            Ok(())
        };
        let result = prepared.and_then(|s| store.commit(s, op & 32 == 0));
        assert_eq!(result, expected);
        assert_eq!(store.frontier, reference.frontier);
        assert_eq!(store.identities.len(), usize::from(last.is_some()));
        if let Some(tile) = HashTile::for_size(reference.frontier.size(), 0, 0) {
            assert_eq!(store.hash_tile(tile), reference.hash_tile(tile));
            let events = tlog::EventTile::for_size(reference.frontier.size(), 0).unwrap();
            assert_eq!(store.events[&0], reference.event_tile(events));
        }
    }
}

struct Round {
    log: Log,
    signature: Box<Signature>,
    replies: [Vec<u8>; 3],
}

static ROUND: LazyLock<Round> = LazyLock::new(|| {
    let mut log = Log::default();
    log.grow_to(3);
    Round {
        log,
        signature: Box::new(VECTORS.bytes("log_3")),
        replies: std::array::from_fn(|i| VECTORS.bytes_vec(&format!("w{i}_3"))),
    }
});

/// Interleave valid, damaged and duplicate replies, proof retries, commit
/// failures and restarts. Track the expected quorum independently.
pub fn check_publication(ops: &[u8]) {
    let mut saved = SavedPublication::default();
    let mut publisher = saved.recover();
    let fixture = &*ROUND;
    let start = publisher.begin(&fixture.log.frontier).unwrap();
    assert!(
        !start
            .commit(&fixture.signature, |a, b| saved.replace(a, b))
            .unwrap()
    );
    let mut seen = [false; 3];
    for &op in ops {
        let index = usize::from(op & 3);
        let id = if index == 3 {
            Identity::from(&DATA.log)
        } else {
            witness(index)
        };
        let complete = seen.iter().filter(|&&v| v).count() == 2;
        let unavailable = if complete {
            Some(Error::NoPendingRound)
        } else if index == 3 {
            Some(Error::UnknownWitness)
        } else if seen[index] {
            Some(Error::Checkpoint(checkpoint::Error::DuplicateWitness))
        } else {
            None
        };
        match (op >> 2) & 7 {
            0..=3 => {
                let mut reply = fixture.replies[index % 3].clone();
                let damage = op & 8 != 0;
                if damage {
                    reply[usize::from(op)] ^= 1;
                }
                let fail = op & 128 != 0;
                let mut writes = 0;
                let result = publisher.accept(id, &reply, |a, b| {
                    writes += 1;
                    !fail && saved.replace(a, b)
                });
                assert_eq!(writes, usize::from(unavailable.is_none() && !damage));
                if let Some(error) = unavailable {
                    assert_eq!(result, Err(error));
                } else if damage {
                    assert_eq!(
                        result,
                        Err(Error::Checkpoint(
                            checkpoint::Error::InvalidWitnessSignature
                        ))
                    );
                } else if fail {
                    assert_eq!(result, Err(Error::CommitFailed));
                } else {
                    seen[index] = true;
                    assert_eq!(result, Ok(seen.iter().filter(|&&v| v).count() == 2));
                }
            }
            4 | 5 => {
                let old = usize::from(op >> 5);
                let stale = (old as u64).to_be_bytes();
                let retry = if op & 4 != 0 { &stale[..7] } else { &stale[..] };
                let result = publisher.request(id, Some(retry), |t| fixture.log.hash_tile(t));
                if let Some(error) = unavailable {
                    assert_eq!(result, Err(error));
                } else if retry.len() != 8 {
                    assert_eq!(result, Err(Error::Checkpoint(checkpoint::Error::Malformed)));
                } else if old > 3 {
                    assert_eq!(result, Err(Error::Log(tlog::Error::InvalidProof)));
                } else {
                    assert_eq!(result.unwrap(), DATA.request(old, 3));
                }
            }
            6 => publisher = saved.recover(),
            _ => {
                let error = publisher.begin(&fixture.log.frontier).err().unwrap();
                assert_eq!(
                    error,
                    if complete {
                        Error::NoGrowth
                    } else {
                        Error::RoundInProgress
                    }
                );
            }
        }
        let count = seen.iter().filter(|&&v| v).count();
        assert_eq!(publisher.snapshot(), saved.snapshot());
        assert_eq!(saved.published.is_some(), count == 2);
        assert_eq!(publisher.pending().is_some(), count < 2);
        for (i, &accepted) in seen.iter().enumerate() {
            assert_eq!(
                publisher.outstanding().any(|id| id == witness(i)),
                !accepted && count < 2
            );
        }
    }
    if let Some(bytes) = saved.published {
        let cp = WitnessedCheckpoint::parse(&bytes)
            .unwrap()
            .verify(&DATA.log, &policy(), None)
            .unwrap();
        assert_eq!(cp.body(), DATA.bodies[3]);
    }
}
