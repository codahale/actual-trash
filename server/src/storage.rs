//! Disk indexes and versioned serving snapshots for key distribution.
//!
//! Each deployment has its own database. A single writer advances private
//! replay or installs a certificate. Readers retain independent snapshots
//! of the serving prefix while the writer commits or reclaims old versions.

pub mod directory;
mod events;
pub mod log;
mod map;
mod replay;
mod snapshot;
// Exercise the SQLite indexes alongside the active redb store before cutover.
#[cfg(test)]
mod sql;
#[cfg(test)]
mod sqlite_events;
#[cfg(test)]
mod sqlite_map;
pub use snapshot::{Reader, Snapshot};

use crate::{Error, Ownership, Result, sync_parent};
use actual_trash_keys::{
    Event, Identity,
    certificate::{Body, Error as Verification, Pins},
    directory::{Effect, PathView, Prefix},
    tlog::{Frontier, REPLAY_WIDTH},
};
use redb::{
    Database, ReadTransaction, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction,
};
use std::{fs::File, path::Path, sync::Arc};

/// Body, frontier, first fork or leaf, and exact certificate. During
/// replay the certificate belongs to the fixed target.
type Version<'a> = (&'a [u8], &'a [u8], Option<&'a [u8; 66]>, &'a [u8]);

const CONFIG: TableDefinition<u8, &[u8]> = TableDefinition::new("deployment");
const SNAPSHOTS: TableDefinition<u64, Version<'_>> = TableDefinition::new("serving");
const RETIRED: TableDefinition<u64, u64> = TableDefinition::new("retired");
const PROGRESS: TableDefinition<u8, (Version<'_>, u64)> = TableDefinition::new("private");

pub const RETENTION: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Log,
    Directory,
}

fn binding(role: Role, pins: &Pins<'_>) -> Vec<u8> {
    let mut out = b"ATDB\x01".to_vec();
    out.push(match role {
        Role::Log => 1,
        Role::Directory => 2,
    });
    out.extend_from_slice(Identity::from(pins.log()).as_bytes());
    out.extend_from_slice(&(pins.threshold() as u16).to_be_bytes());
    out.extend_from_slice(&(pins.faults() as u16).to_be_bytes());
    for id in pins.witnesses().keys() {
        out.extend_from_slice(id.as_bytes());
    }
    out
}

fn check_binding(db: &ReadTransaction, expected: &[u8]) -> Result<()> {
    if db.open_table(CONFIG)?.get(0)?.ok_or(Error::Schema)?.value() != expected {
        return Err(Error::Configuration);
    }
    Ok(())
}

fn database_builder() -> redb::Builder {
    let mut builder = Database::builder();
    builder
        .set_cache_size(16 * 1024 * 1024)
        .set_check_integrity_on_open(true);
    builder
}

struct Owned {
    db: Database,
    _lock: Ownership,
}

impl Owned {
    fn write(&self) -> Result<WriteTransaction> {
        let mut tx = self.db.begin_write()?;
        tx.set_two_phase_commit(true);
        Ok(tx)
    }
}

struct State {
    body: Body,
    frontier: Frontier,
    first: Option<Prefix>,
}

impl State {
    fn genesis(pins: &Pins<'_>) -> Self {
        Self {
            body: Body::genesis(pins.log()),
            frontier: Frontier::default(),
            first: None,
        }
    }

    fn load((body, roots, first, _): Version<'_>) -> Result<Self> {
        let body = Body::parse(body)?;
        let (roots, extra) = roots.as_chunks::<64>();
        let frontier = Frontier::restore(body.tree_size(), roots)?;
        body.check_frontier(&frontier)?;
        let first = first.map(|path| map::decode(path)).transpose()?;
        if !extra.is_empty() || first.is_none() != (body.tree_size() == 0) {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            body,
            frontier,
            first,
        })
    }

    fn paths(&self, db: &ReadTransaction, ids: &[Identity]) -> Result<PathView> {
        map::load(db, &self.body, self.first, ids)
    }

    fn install(&self, db: &WriteTransaction, cert: &[u8], now: u64) -> Result<()> {
        let size = self.body.tree_size();
        let mut versions = db.open_table(SNAPSHOTS)?;
        if let Some((prior, _)) = versions.last()?
            && prior.value() < size
        {
            db.open_table(RETIRED)?.insert(prior.value(), now)?;
        }
        let first = self.first.map(map::encode);
        versions.insert(
            size,
            (
                self.body.encode().as_slice(),
                self.frontier.roots().as_flattened(),
                first.as_ref(),
                cert,
            ),
        )?;
        db.open_table(PROGRESS)?.remove(0)?;
        Ok(())
    }

    fn stage(&self, db: &WriteTransaction, target: &[u8], base: u64) -> Result<()> {
        let first = self.first.map(map::encode);
        db.open_table(PROGRESS)?.insert(
            0,
            (
                (
                    self.body.encode().as_slice(),
                    self.frontier.roots().as_flattened(),
                    first.as_ref(),
                    target,
                ),
                base,
            ),
        )?;
        Ok(())
    }
}

struct Progress {
    state: State,
    target: Vec<u8>,
}

fn recover_progress(
    db: &ReadTransaction,
    pins: &Pins<'_>,
    base: &Body,
) -> Result<Option<Progress>> {
    let table = db.open_table(PROGRESS)?;
    let Some(row) = table.get(0)? else {
        return Ok(None);
    };
    let (data, origin) = row.value();
    let state = State::load(data)?;
    let target = data.3;
    let verified = pins.verify(target)?;
    let size = state.body.tree_size();
    if origin != base.tree_size()
        || size <= base.tree_size()
        || size >= verified.body().tree_size()
        || !size.is_multiple_of(REPLAY_WIDTH)
    {
        return Err(Error::Corrupt);
    }
    // Both extend the serving state. A disagreement between the target
    // and the private reduction must reach the durable halt at completion.
    state.body.check_successor(base)?;
    verified.body().check_successor(base)?;
    Ok(Some(Progress {
        state,
        target: target.to_vec(),
    }))
}

/// Single writer. Readers can finish an existing lookup during a commit.
pub struct Store<'a> {
    owned: Arc<Owned>,
    role: Role,
    pins: Pins<'a>,
}

impl<'a> Store<'a> {
    pub fn create(path: &Path, role: Role, pins: Pins<'a>) -> Result<Self> {
        File::create_new(path)?;
        Self::connect(path, role, pins, true)
    }

    pub fn open(path: &Path, role: Role, pins: Pins<'a>) -> Result<Self> {
        Self::connect(path, role, pins, false)
    }

    fn connect(path: &Path, role: Role, pins: Pins<'a>, create: bool) -> Result<Self> {
        let path = path.canonicalize()?;
        let lock = Ownership::acquire(&path)?;
        let builder = database_builder();
        let db = if create {
            builder.create(&path)?
        } else {
            builder.open(&path)?
        };
        let owned = Arc::new(Owned { db, _lock: lock });
        let config = binding(role, &pins);
        if create {
            let tx = owned.write()?;
            tx.open_table(CONFIG)?.insert(0, config.as_slice())?;
            tx.open_table(SNAPSHOTS)?;
            tx.open_table(PROGRESS)?;
            tx.open_table(RETIRED)?;
            if role == Role::Directory {
                replay::init(&tx)?;
            }
            events::init(&tx)?;
            map::init(&tx)?;
            tx.commit()?;
            sync_parent(path.parent().ok_or(Error::Configuration)?)?;
        }
        let mut store = Self { owned, role, pins };
        let db = store.owned.db.begin_read()?;
        check_binding(&db, &config)?;
        let state = store.base(&db)?;
        if role == Role::Directory && !create {
            store.check_private(&db, &state)?;
            if replay::outstanding(&db)? {
                store.resolve(directory::now()?)?;
            }
        }
        Ok(store)
    }

    pub fn reader(&self) -> Reader {
        Reader(self.owned.clone())
    }

    fn base(&self, db: &ReadTransaction) -> Result<State> {
        match snapshot::current(db)? {
            Some((state, certificate)) => {
                if self.pins.verify(&certificate)?.body() != &state.body {
                    return Err(Error::Corrupt);
                }
                Ok(state)
            }
            None => Ok(State::genesis(&self.pins)),
        }
    }

    /// Resume a private replay at the exact target originally selected.
    pub fn pending(&self) -> Result<Option<(Body, Frontier, Vec<u8>)>> {
        let db = self.owned.db.begin_read()?;
        let base = self.base(&db)?;
        Ok(recover_progress(&db, &self.pins, &base.body)?
            .map(|p| (p.state.body, p.state.frontier, p.target)))
    }

    /// A restricted view of prior leaves for log batch construction.
    pub fn paths(&self, ids: &[Identity]) -> Result<PathView> {
        let db = self.owned.db.begin_read()?;
        self.base(&db)?.paths(&db, ids)
    }

    /// Discard private directory indexes together with their occurrences.
    pub fn discard_progress(&mut self) -> Result<()> {
        if self.role != Role::Directory {
            return Err(Error::Configuration);
        }
        if replay::outstanding(&self.owned.db.begin_read()?)? {
            return Err(Error::ReplayHalted);
        }
        self.reset_private()
    }

    fn reset_private(&mut self) -> Result<()> {
        if self.role != Role::Directory {
            return Err(Error::Configuration);
        }
        let size = self.base(&self.owned.db.begin_read()?)?.body.tree_size();
        let tx = self.owned.write()?;
        map::discard_after(&tx, size)?;
        events::discard_after(&tx, size)?;
        tx.open_table(PROGRESS)?.remove(0)?;
        tx.commit()?;
        Ok(())
    }

    /// Existing readers keep their original view across pruning.
    pub fn prune(&mut self, now: u64) -> Result<()> {
        let Some(cutoff) = now.checked_sub(RETENTION) else {
            return Ok(());
        };
        let tx = self.owned.write()?;
        {
            let mut versions = tx.open_table(SNAPSHOTS)?;
            let mut retired = tx.open_table(RETIRED)?;
            for item in retired.extract_if(.., |_, time| time <= cutoff)? {
                let (key, _) = item?;
                versions.remove(key.value())?.ok_or(Error::Corrupt)?;
            }
            if let Some((n, _)) = versions.first()? {
                map::prune(&tx, n.value())?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

// All index updates here are private to the caller's transaction.
fn reduce(
    db: &ReadTransaction,
    tx: &WriteTransaction,
    state: &State,
    frontier: Frontier,
    events: Vec<Event<'_>>,
) -> Result<State> {
    let mut ids = Vec::with_capacity(events.len());
    let mut verified = Vec::with_capacity(events.len());
    for event in events {
        let entry = event.verify().map_err(|_| Verification::InvalidEvent)?;
        ids.push(event.identity());
        verified.push(entry);
    }
    ids.sort_unstable();
    ids.dedup();
    let mut view = state.paths(db, &ids)?;
    for event in &verified {
        if view.append(event)? != Effect::RepeatedRevoke {
            events::record(tx, &view.leaf(event.event().identity())?)?;
        }
    }
    if frontier.size() != view.size() {
        return Err(Error::Corrupt);
    }
    let body = Body::from_parts(
        state.body.log_id(),
        view.size(),
        frontier.root(),
        view.root(),
        view.population().clone(),
    )?;
    map::save(tx, &view)?;
    Ok(State {
        body,
        frontier,
        first: view.first(),
    })
}

#[cfg(test)]
mod tests;
