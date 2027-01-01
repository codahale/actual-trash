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
mod sql;
pub use snapshot::{Reader, Snapshot};

use crate::{Error, Result, sync_parent};
use actual_trash_keys::{
    Event, Identity,
    certificate::{Body, Error as Verification, Pins},
    directory::{Effect, PathView, Prefix},
    tlog::{Frontier, REPLAY_WIDTH},
};
use rusqlite::{Connection, params};
use sql::{Database, Write, key, number};
use std::{fs::File, path::Path, sync::Arc};

fn sidecar(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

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

fn check_binding(db: &Connection, expected: &[u8]) -> Result<()> {
    let saved: Vec<u8> = db.query_row("SELECT binding FROM deployment WHERE id=0", [], |r| {
        r.get(0)
    })?;
    if saved != expected {
        return Err(Error::Configuration);
    }
    Ok(())
}

struct Owned {
    role: Role,
    pins: std::sync::Mutex<std::collections::BTreeMap<u64, usize>>,
    db: Database,
}

impl Owned {
    fn write(&self) -> Result<Write<'_>> {
        self.db.begin_write()
    }
}

// Both serving and private rows use the same state columns. Private
// certificates refer to the final target, not the current cursor.
fn load_version(row: &rusqlite::Row<'_>) -> Result<(State, Vec<u8>)> {
    let size = number(row.get(0)?);
    let body = Body::parse(&row.get::<_, Vec<u8>>(1)?)?;
    let bytes: Vec<u8> = row.get(2)?;
    let (roots, extra) = bytes.as_chunks::<64>();
    let frontier = Frontier::restore(size, roots)?;
    body.check_frontier(&frontier)?;
    let first = row
        .get::<_, Option<[u8; 66]>>(3)?
        .as_ref()
        .map(|p| map::decode(p))
        .transpose()?;
    if size != body.tree_size() || !extra.is_empty() || first.is_none() != (size == 0) {
        return Err(Error::Corrupt);
    }
    Ok((
        State {
            body,
            frontier,
            first,
        },
        row.get(4)?,
    ))
}

#[derive(Clone, PartialEq, Eq)]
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

    fn paths(&self, db: &Connection, ids: &[Identity]) -> Result<PathView> {
        map::load(db, &self.body, self.first, ids)
    }

    fn install(&self, db: &Connection, cert: &[u8], now: u64) -> Result<()> {
        let size = self.body.tree_size();
        db.execute(
            "UPDATE serving SET retired=? WHERE retired IS NULL AND size < ?",
            [key(now), key(size)],
        )?;
        db.execute(
            "INSERT INTO serving(size,body,frontier,first,certificate) VALUES(?,?,?,?,?)
            ON CONFLICT(size) DO UPDATE SET certificate=excluded.certificate",
            params![
                key(size),
                self.body.encode(),
                self.frontier.roots().as_flattened(),
                self.first.map(map::encode),
                cert
            ],
        )?;
        db.execute("DELETE FROM private", [])?;
        Ok(())
    }

    fn stage(&self, db: &Connection, target: &[u8], base: u64) -> Result<()> {
        db.execute(
            "INSERT OR REPLACE INTO private(id,size,body,frontier,first,certificate,origin)
            VALUES(0,?,?,?,?,?,?)",
            params![
                key(self.body.tree_size()),
                self.body.encode(),
                self.frontier.roots().as_flattened(),
                self.first.map(map::encode),
                target,
                key(base)
            ],
        )?;
        Ok(())
    }
}

struct Progress {
    state: State,
    target: Vec<u8>,
}

fn recover_progress(db: &Connection, pins: &Pins<'_>, base: &Body) -> Result<Option<Progress>> {
    let mut stmt = db.prepare_cached(
        "SELECT size,body,frontier,first,certificate,origin FROM private WHERE id=0",
    )?;
    let mut rows = stmt.query([])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let (state, target) = load_version(row)?;
    let origin = number(row.get(5)?);
    let verified = pins.verify(&target)?;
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
    Ok(Some(Progress { state, target }))
}

/// Single writer. Readers can finish an existing lookup during a commit.
pub struct Store<'a> {
    owned: Arc<Owned>,
    pins: Pins<'a>,
}

impl<'a> Store<'a> {
    pub fn create(path: &Path, role: Role, pins: Pins<'a>) -> Result<Self> {
        for suffix in ["-wal", "-shm", "-journal"] {
            if sidecar(path, suffix).try_exists()? {
                return Err(Error::Configuration);
            }
        }
        File::create_new(path)?;
        Self::connect(path, role, pins, true)
    }

    pub fn open(path: &Path, role: Role, pins: Pins<'a>) -> Result<Self> {
        Self::connect(path, role, pins, false)
    }

    fn connect(path: &Path, role: Role, pins: Pins<'a>, create: bool) -> Result<Self> {
        let path = path.canonicalize()?;
        let db = Database::open(&path)?;
        let owned = Arc::new(Owned {
            role,
            pins: Default::default(),
            db,
        });
        let config = binding(role, &pins);
        if create {
            let tx = owned.write()?;
            tx.execute_batch(
                "CREATE TABLE deployment(
                    id INTEGER PRIMARY KEY CHECK(id=0),
                    binding BLOB NOT NULL
                ) STRICT;
                CREATE TABLE serving(
                    size INTEGER PRIMARY KEY,
                    body BLOB NOT NULL,
                    frontier BLOB NOT NULL,
                    first BLOB,
                    certificate BLOB NOT NULL,
                    retired INTEGER,
                    expired INTEGER NOT NULL DEFAULT 0
                ) STRICT;
                CREATE TABLE private(
                    id INTEGER PRIMARY KEY CHECK(id=0),
                    size INTEGER NOT NULL,
                    body BLOB NOT NULL,
                    frontier BLOB NOT NULL,
                    first BLOB,
                    certificate BLOB NOT NULL,
                    origin INTEGER NOT NULL
                ) STRICT;",
            )?;
            tx.execute("INSERT INTO deployment VALUES(0,?)", [&config])?;
            if role == Role::Directory {
                replay::init(&tx)?;
            }
            events::init(&tx)?;
            map::init(&tx)?;
            tx.commit()?;
            sync_parent(path.parent().ok_or(Error::Configuration)?)?;
        }
        let mut store = Self { owned, pins };
        let db = store.owned.db.begin_read()?;
        check_binding(&db, &config)?;
        let state = store.base(&db)?;
        if role == Role::Directory && !create {
            store.check_private(&db, &state)?;
            if replay::outstanding(&db)? {
                drop(db);
                store.resolve(directory::now()?)?;
            }
        }
        Ok(store)
    }

    pub fn reader(&self) -> Reader {
        Reader(self.owned.clone())
    }

    fn base(&self, db: &Connection) -> Result<State> {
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
        if self.owned.role != Role::Directory {
            return Err(Error::Configuration);
        }
        if replay::outstanding(&*self.owned.db.begin_read()?)? {
            return Err(Error::ReplayHalted);
        }
        self.reset_private()
    }

    fn reset_private(&mut self) -> Result<()> {
        if self.owned.role != Role::Directory {
            return Err(Error::Configuration);
        }
        let tx = self.owned.write()?;
        let size = self.base(&tx)?.body.tree_size();
        map::discard_after(&tx, size)?;
        events::discard_after(&tx, size)?;
        tx.execute("DELETE FROM private", [])?;
        tx.commit()?;
        Ok(())
    }

    /// Existing readers keep their original view across pruning.
    pub fn prune(&mut self, now: u64) -> Result<()> {
        let Some(cutoff) = now.checked_sub(RETENTION) else {
            return Ok(());
        };
        // Serialize pin acquisition with retiring metadata. A reader that
        // already selected an expired version still needs its map paths.
        let pins = self.owned.pins.lock().map_err(|_| Error::Corrupt)?;
        let tx = self.owned.write()?;
        tx.execute(
            "UPDATE serving SET expired=1 WHERE retired<=? AND expired=0",
            [key(cutoff)],
        )?;
        match pins.keys().next() {
            Some(&size) => tx.execute(
                "DELETE FROM serving WHERE expired=1 AND size<?",
                [key(size)],
            )?,
            None => tx.execute("DELETE FROM serving WHERE expired=1", [])?,
        };
        let first: Option<i64> = tx.query_row("SELECT min(size) FROM serving", [], |r| r.get(0))?;
        if let Some(n) = first {
            map::prune(&tx, number(n))?;
        }
        tx.commit()?;
        Ok(())
    }
}

// All index updates here are private to the caller's transaction.
fn reduce(
    tx: &Connection,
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
    let mut view = state.paths(tx, &ids)?;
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
