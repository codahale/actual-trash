use super::{LogStore, binding};
use crate::{Error, Result, db};
use actual_trash_keys::{
    Identity, State, VerifyingKey87,
    checkpoint::WitnessPolicy,
    log::{
        Publication,
        audit::{self, Auditor, Report},
    },
    tlog::{MAX_TILE_LEVEL, TILE_WIDTH},
};
use rusqlite::{Connection, OpenFlags, Row, Rows};
use std::path::Path;

/// Verify a single SQLite snapshot, without signing, migrating or repairing it.
/// `retained` is an optional, independently saved binary /checkpoint response.
/// Without one, an internally consistent older database can pass.
pub fn audit_log(
    path: impl AsRef<Path>,
    log: &VerifyingKey87,
    policy: WitnessPolicy<'_>,
    retained: Option<&[u8]>,
) -> Result<Report> {
    let expected = binding(log, &policy)?;
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA query_only = ON;")?;
    let store = LogStore { db, log, policy };
    let snapshot = store.db.unchecked_transaction()?;
    let version = db::validate(&snapshot, "log", &expected)?;
    let integrity: String = snapshot.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
    if integrity != "ok" {
        return Err(Error::Audit(format!(
            "SQLite integrity check ({integrity})"
        )));
    }
    let head = store
        .frontier()
        .map_err(|e| Error::Audit(format!("head frontier ({e})")))?;
    let mut audit = start(&store, retained)?;
    check_tiles(&snapshot, &mut audit, head.size())?;
    check_identities(&snapshot, &audit)?;
    let report = audit.finish(&head).map_err(failure)?;
    if version == 2 {
        // Window timing is local policy and cannot be inferred from signed events.
        let (total, used, orphan): (u32, i64, bool) = snapshot
            .query_row(
                "SELECT total, (SELECT coalesce(sum(used), 0) FROM admission_id),
                    EXISTS(SELECT 1 FROM admission_id AS a
                           WHERE NOT EXISTS(SELECT 1 FROM identities WHERE id = a.id))
             FROM admission WHERE singleton = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| Error::Audit(format!("admission counters ({e})")))?;
        if orphan
            || u64::from(total) > report.size
            || used as u64 > report.size
            || used.min(i64::from(u32::MAX)) > i64::from(total)
        {
            return Err(Error::Audit("admission counters".into()));
        }
    }
    Ok(report)
}

fn failure(e: audit::Error) -> Error {
    Error::Audit(e.to_string())
}

fn start(store: &LogStore<'_>, retained: Option<&[u8]>) -> Result<Auditor> {
    let mut query = store
        .db
        .prepare("SELECT published, pending FROM head WHERE singleton = 1")?;
    let mut rows = query.query([])?;
    let row = rows.next()?.ok_or(Error::Corrupt)?;
    let saved = Publication {
        published: row
            .get_ref(0)?
            .as_blob_or_null()
            .map_err(|_| Error::Corrupt)?,
        pending: row
            .get_ref(1)?
            .as_blob_or_null()
            .map_err(|_| Error::Corrupt)?,
    };
    Auditor::new(store.log, store.policy.clone(), saved, retained).map_err(failure)
}

// One ordered cursor per level. Never concatenate slots, since even a
// correctly framed byte stream can have incorrect storage boundaries.
fn check_tiles(db: &Connection, audit: &mut Auditor, size: u64) -> Result<()> {
    let mut queries = (-1..=MAX_TILE_LEVEL as i64)
        .map(|_| db.prepare("SELECT idx, slot, data FROM tiles WHERE level = ? ORDER BY idx, slot"))
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut levels = queries
        .iter_mut()
        .zip(-1..)
        .map(|(stmt, level)| stmt.query([level]))
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for i in 0..size {
        let index = i / TILE_WIDTH as u64;
        let slot = (i % TILE_WIDTH as u64) as usize + 1;
        let frame = next_slot(&mut levels[0], -1, index, slot)?;
        for (tile, hash) in audit.push(frame).map_err(failure)? {
            let (level, index, slot) = (tile.level() as i64, tile.index(), tile.width());
            if next_slot(&mut levels[level as usize + 1], level, index, slot)? != hash {
                return Err(Error::Audit(format!(
                    "hash tile {level}/{index} slot {slot}"
                )));
            }
        }
    }
    for (rows, level) in levels.iter_mut().zip(-1..) {
        if let Some(row) = rows.next()? {
            let index = u64::from_be_bytes(row.get(0)?);
            let slot: i64 = row.get(1)?;
            return Err(Error::Audit(format!(
                "extra tile {level}/{index} slot {slot}"
            )));
        }
    }
    Ok(())
}

fn next_slot<'a>(rows: &'a mut Rows<'_>, level: i64, index: u64, slot: usize) -> Result<&'a [u8]> {
    let missing = || {
        Error::Audit(format!(
            "missing or invalid tile {level}/{index} slot {slot}"
        ))
    };
    let row = rows.next()?.ok_or_else(missing)?;
    if row.get::<_, [u8; 8]>(0)? != index.to_be_bytes() || row.get::<_, i64>(1)? != slot as i64 {
        return Err(missing());
    }
    row.get_ref(2)?.as_blob().map_err(|_| missing())
}

fn check_identities(db: &Connection, audit: &Auditor) -> Result<()> {
    let mut statement = db.prepare("SELECT id, seq, ek, leaf FROM identities ORDER BY id")?;
    let mut rows = statement.query([])?;
    let read_id = |r: &Row<'_>| Ok::<_, rusqlite::Error>(Identity::from_bytes(r.get(0)?));
    for (&id, state) in audit.identities() {
        let missing = || Error::Audit(format!("missing identity {id}"));
        let row = rows.next()?.ok_or_else(missing)?;
        let actual = read_id(row)?;
        if actual < id {
            return Err(Error::Audit(format!("extra identity {actual}")));
        }
        if actual != id {
            return Err(missing());
        }
        let (seq, ek, leaf) = match state {
            State::Revoked => (None, None, None),
            State::Active { seq, ek, leaf_hash } => (
                Some(seq.to_be_bytes()),
                ek.as_ref().map(|k| k.as_bytes().as_slice()),
                Some(leaf_hash.as_slice()),
            ),
        };
        let bytes = |i: usize| {
            row.get_ref(i)?
                .as_blob_or_null()
                .map_err(|_| Error::Corrupt)
        };
        if bytes(1)? != seq.as_ref().map(|s| s.as_slice()) || bytes(2)? != ek || bytes(3)? != leaf {
            return Err(Error::Audit(format!("identity {id}")));
        }
    }
    if let Some(row) = rows.next()? {
        return Err(Error::Audit(format!("extra identity {}", read_id(row)?)));
    }
    Ok(())
}
