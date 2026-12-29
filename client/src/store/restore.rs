use super::{Error, Result};
use actual_trash_keys::{
    EncapsulationKey1024 as Key, Event, Identity, State,
    checkpoint::WitnessedCheckpoint,
    client::{Freshness, OwnIdentity, Pending, Reason, Snapshot},
    tlog::{Frontier, Hash, MAX_TILE_ENTRY_SIZE, TILE_WIDTH, leaf_hash},
};
use rusqlite::{Connection, OptionalExtension, Row};

fn key(row: &Row<'_>, column: usize) -> Result<Option<Box<Key>>> {
    row.get::<_, Option<[u8; Key::SIZE]>>(column)?
        .as_ref()
        .map(Key::from_bytes)
        .transpose()
        .map_err(|_| Error::Corrupt)
        .map(|k| k.map(Box::new))
}

fn pending(id: Identity, bytes: &[u8]) -> Result<Pending> {
    let event = Event::parse(bytes).map_err(|_| Error::Corrupt)?;
    if event.is_revoke() || event.identity() != id {
        return Err(Error::Corrupt);
    }
    let verified = event.verify().map_err(|_| Error::Corrupt)?;
    Ok(Pending {
        leaf_hash: leaf_hash(bytes),
        ek: verified.encapsulation_key().cloned().map(Box::new),
    })
}

fn head(db: &Connection, threshold: usize) -> Result<Snapshot> {
    let mut stmt = db.prepare(
        "SELECT checkpoint, size, roots, freshness, verified_at, deferred_lag FROM head WHERE singleton=1",
    )?;
    let mut rows = stmt.query([])?;
    let row = rows.next()?.ok_or(Error::Corrupt)?;
    let checkpoint = row
        .get_ref(0)?
        .as_blob_or_null()
        .map_err(|_| Error::Corrupt)?;
    if checkpoint.is_some_and(|cp| cp.len() > WitnessedCheckpoint::MAX_SIZE) {
        return Err(Error::Corrupt);
    }
    let size = u64::from_be_bytes(row.get(1)?);
    let bytes = row.get_ref(2)?.as_blob().map_err(|_| Error::Corrupt)?;
    let (roots, tail) = bytes.as_chunks();
    if !tail.is_empty() {
        return Err(Error::Corrupt);
    }
    let frontier = Frontier::restore(size, roots).map_err(|_| Error::Corrupt)?;
    // Bound the allocation before Client::restore checks framing and roots.
    let width = (size % TILE_WIDTH as u64) as i64;
    let partial_tile = db
        .query_row(
            "SELECT frames FROM partial_tile WHERE singleton=1 AND length(frames) BETWEEN ? AND ?",
            [width * 4, width * (4 + MAX_TILE_ENTRY_SIZE as i64)],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_default();
    let verified = row.get::<_, Option<[u8; 8]>>(4)?.map(u64::from_be_bytes);
    let freshness = match row.get::<_, Option<String>>(3)?.as_deref() {
        None if checkpoint.is_none() => None,
        Some("deferred") if row.get::<_, bool>(5)? => {
            if threshold == 0 {
                return Err(Error::Corrupt);
            }
            Some(Freshness::NotFresh(Reason::WitnessLagDeferred))
        }
        Some("deferred") => Some(Freshness::NotFresh(Reason::BudgetDeferred)),
        _ if checkpoint.is_none() => return Err(Error::Corrupt),
        Some("verified") if threshold > 0 && verified.is_some() => Some(Freshness::Verified),
        Some("lag") if threshold > 0 => Some(Freshness::NotFresh(Reason::WitnessLag)),
        Some("shortfall") if threshold > 0 => Some(Freshness::NotFresh(Reason::WitnessShortfall)),
        Some("unwitnessed") if threshold == 0 => Some(Freshness::NotFresh(Reason::NoWitnesses)),
        _ => return Err(Error::Corrupt),
    };
    if threshold == 0 && verified.is_some() {
        return Err(Error::Corrupt);
    }
    Ok(Snapshot {
        checkpoint: checkpoint.map(<[u8]>::to_vec),
        frontier,
        partial_tile,
        freshness,
        last_verified_sync_time: verified,
        ..Snapshot::default()
    })
}

pub(super) fn snapshot(db: &Connection, threshold: usize) -> Result<Snapshot> {
    let check: String = db.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    if check != "ok" {
        return Err(Error::Corrupt);
    }
    let mut snapshot = head(db, threshold)?;
    let size = snapshot.frontier.size();
    let mut available = size;
    let mut stmt = db.prepare("SELECT id, seq, ek, leaf FROM identities")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id = Identity::from_bytes(row.get(0)?);
        let seq = row.get::<_, Option<[u8; 8]>>(1)?.map(u64::from_be_bytes);
        // An active identity at sequence n required at least n+1 entries.
        available = available
            .checked_sub(1)
            .and_then(|n| n.checked_sub(seq.unwrap_or(0)))
            .ok_or(Error::Corrupt)?;
        let state = match (seq, key(row, 2)?, row.get::<_, Option<Hash>>(3)?) {
            (None, None, None) => State::Revoked,
            (Some(seq), ek, Some(leaf_hash)) => State::Active { seq, ek, leaf_hash },
            _ => return Err(Error::Corrupt),
        };
        snapshot.identities.insert(id, state);
    }
    let mut stmt = db.prepare("SELECT id FROM imported")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        snapshot.imported.insert(Identity::from_bytes(row.get(0)?));
    }
    let mut stmt = db.prepare("SELECT id, active, pending FROM owners")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id = Identity::from_bytes(row.get(0)?);
        let raw = row
            .get_ref(2)?
            .as_blob_or_null()
            .map_err(|_| Error::Corrupt)?;
        let pending = raw.map(|bytes| pending(id, bytes)).transpose()?;
        snapshot.own.insert(
            id,
            OwnIdentity {
                active: key(row, 1)?,
                pending,
                ..OwnIdentity::default()
            },
        );
    }
    let mut stmt = db.prepare("SELECT owner, leaf FROM authorized")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id = Identity::from_bytes(row.get(0)?);
        snapshot
            .own
            .get_mut(&id)
            .ok_or(Error::Corrupt)?
            .authorized
            .insert(row.get(1)?);
    }
    for (id, own) in &snapshot.own {
        if let Some(p) = &own.pending
            && (!own.authorized.contains(&p.leaf_hash)
                || matches!(snapshot.identities.get(id), Some(State::Active {leaf_hash, ..}) if *leaf_hash == p.leaf_hash))
        {
            return Err(Error::Corrupt);
        }
    }
    let mut stmt = db.prepare("SELECT owner, idx, leaf FROM alerts")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id = Identity::from_bytes(row.get(0)?);
        let index = u64::from_be_bytes(row.get(1)?);
        if index >= size {
            return Err(Error::Corrupt);
        }
        snapshot
            .own
            .get_mut(&id)
            .ok_or(Error::Corrupt)?
            .unreviewed
            .insert(index, row.get(2)?);
    }
    Ok(snapshot)
}
