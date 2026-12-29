use super::{Deployment, Error, Result, local, restore};
use actual_trash_keys::{
    DecapsulationKey1024, Identity, State,
    client::{Client, Freshness, Pending, Reason, Update},
};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use std::{fs::OpenOptions, io, path::Path, time::Duration};

pub(super) struct Database {
    conn: Connection,
    generation: Option<i64>,
}

fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA foreign_keys = ON;
         PRAGMA secure_delete = ON;
         PRAGMA synchronous = FULL;
         PRAGMA fullfsync = ON;",
    )?;
    Ok(db)
}

pub(super) fn changed(count: usize) -> Result<()> {
    if count != 1 {
        return Err(Error::Corrupt);
    }
    Ok(())
}

fn status(value: Freshness) -> &'static str {
    match value {
        Freshness::Verified => "verified",
        Freshness::NotFresh(Reason::WitnessShortfall) => "shortfall",
        Freshness::NotFresh(Reason::WitnessLag) => "lag",
        Freshness::NotFresh(Reason::BudgetDeferred | Reason::WitnessLagDeferred) => "deferred",
        Freshness::NotFresh(Reason::NoWitnesses) => "unwitnessed",
    }
}

impl Database {
    pub fn create(path: &Path, binding: &[u8]) -> Result<Self> {
        let mut file = OpenOptions::new();
        file.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            file.mode(0o600);
        }
        file.open(path).map_err(|err| match err.kind() {
            io::ErrorKind::AlreadyExists => Error::AlreadyExists,
            _ => Error::Io(err),
        })?;
        let mut conn = connect(path)?;
        let journal: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        if journal != "wal" {
            return Err(Error::Schema);
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(include_str!("schema.sql"))?;
        tx.execute_batch(include_str!("partial_tile.sql"))?;
        tx.execute_batch(include_str!("deferred_lag.sql"))?;
        tx.execute("INSERT INTO head(singleton,binding) VALUES(1,?)", [binding])?;
        tx.commit().map_err(Error::CommitUnknown)?;
        Ok(Self {
            conn,
            generation: Some(0),
        })
    }

    pub fn open<'a>(
        path: &Path,
        deployment: &Deployment<'a>,
    ) -> Result<(Self, Client<'a>, local::Records)> {
        let policy = deployment.policy()?;
        let binding = deployment.binding()?;
        if !path.try_exists().map_err(Error::Io)? {
            return Err(Error::Uninitialized);
        }
        let mut conn = connect(path)?;
        // Serialize upgrades, then recheck the version in case another
        // opener migrated while we waited. Normal opens stay read-only.
        let tx = if matches!(
            conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
            3 | 4
        ) {
            conn.transaction_with_behavior(TransactionBehavior::Immediate)?
        } else {
            conn.transaction()?
        };
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let application: i64 = tx.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        let journal: String = tx.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        if version == 0 && application == 0 {
            return Err(Error::Uninitialized);
        }
        if !matches!(version, 3..=5) || application != 0x4154434c || journal != "wal" {
            return Err(Error::Schema);
        }
        let (matches, generation): (bool, i64) = tx.query_row(
            "SELECT binding = ?, generation FROM head WHERE singleton = 1",
            [binding],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if !matches {
            return Err(Error::Configuration);
        }
        if version == 3 {
            tx.execute_batch(include_str!("partial_tile.sql"))?;
        }
        if version < 5 {
            tx.execute_batch(include_str!("deferred_lag.sql"))?;
        }
        let snapshot = restore::snapshot(&tx, policy.threshold())?;
        let client =
            Client::restore(deployment.log.0, policy, snapshot).map_err(|_| Error::Corrupt)?;
        let records = local::load(&tx, &client)?;
        tx.commit().map_err(Error::CommitUnknown)?;
        Ok((
            Self {
                conn,
                generation: Some(generation),
            },
            client,
            records,
        ))
    }

    pub fn check(&self) -> Result<()> {
        let expected = self.generation.ok_or(Error::Stale)?;
        let current: i64 =
            self.conn
                .query_row("SELECT generation FROM head WHERE singleton = 1", [], |r| {
                    r.get(0)
                })?;
        if current != expected {
            return Err(Error::Stale);
        }
        Ok(())
    }

    pub fn read(&self) -> Result<Transaction<'_>> {
        let tx = self.conn.unchecked_transaction()?;
        self.check()?;
        Ok(tx)
    }

    // Fence every mutation, including imports, reviews and same-size syncs.
    // A checkpoint size alone would miss concurrent local-only updates.
    pub fn write<T>(&mut self, apply: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let old = self.generation.ok_or(Error::Stale)?;
        let next = old.checked_add(1).ok_or(Error::Corrupt)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute(
            "UPDATE head SET generation = ? WHERE singleton = 1 AND generation = ?",
            [next, old],
        )? != 1
        {
            return Err(Error::Stale);
        }
        let value = apply(&tx)?;
        self.generation = None;
        tx.commit().map_err(Error::CommitUnknown)?;
        self.generation = Some(next);
        Ok(value)
    }

    pub fn authorize(
        &mut self,
        id: Identity,
        pending: &Pending,
        raw: &[u8],
        key: Option<&DecapsulationKey1024>,
    ) -> Result<()> {
        self.write(|tx| {
            if let Some(key) = key {
                if pending.ek.as_deref() != Some(key.encapsulation_key()) {
                    return Err(Error::KeyMismatch);
                }
                local::save_receiver(tx, id, key)?;
            }
            tx.execute(
                "INSERT INTO authorized VALUES(?,?) ON CONFLICT DO NOTHING",
                params![id.as_bytes(), pending.leaf_hash],
            )?;
            changed(tx.execute(
                "UPDATE owners SET pending = ? WHERE id = ? AND EXISTS
                 (SELECT 1 FROM authorized WHERE owner = owners.id AND leaf = ?)",
                params![raw, id.as_bytes(), pending.leaf_hash],
            )?)?;
            local::update_receivers(tx, id, pending.ek.as_deref())
        })
    }

    #[cfg(feature = "sync")]
    pub fn defer(&mut self, freshness: Freshness) -> Result<()> {
        self.write(|tx| {
            changed(tx.execute(
                "UPDATE head SET freshness = ?, deferred_lag = ? WHERE singleton = 1",
                params![
                    status(freshness),
                    freshness == Freshness::NotFresh(Reason::WitnessLagDeferred)
                ],
            )?)
        })
    }

    pub fn apply(&mut self, update: &Update) -> Result<()> {
        self.write(|tx| {
            let mut put = tx.prepare(
                "INSERT INTO identities VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                 seq=excluded.seq, ek=excluded.ek, leaf=excluded.leaf
                 WHERE identities.seq IS NOT NULL",
            )?;
            for (id, entry) in &update.identities {
                let (seq, ek, leaf) = match entry {
                    State::Active { seq, ek, leaf_hash } => (
                        Some(seq.to_be_bytes()),
                        ek.as_ref().map(|k| k.as_bytes()),
                        Some(leaf_hash),
                    ),
                    State::Revoked => (None, None, None),
                };
                changed(put.execute(params![id.as_bytes(), seq, ek, leaf])?)?;
            }
            for (id, own) in &update.own {
                if let Some(promotion) = &own.promotion {
                    changed(tx.execute(
                        "UPDATE owners SET active = ?, pending = NULL
                         WHERE id = ? AND pending IS NOT NULL",
                        params![promotion.ek.as_ref().map(|k| k.as_bytes()), id.as_bytes()],
                    )?)?;
                    local::update_receivers(tx, *id, None)?;
                }
                for (index, leaf) in &own.alerts {
                    changed(tx.execute(
                        "INSERT INTO alerts VALUES(?,?,?)",
                        params![index.to_be_bytes(), id.as_bytes(), leaf],
                    )?)?;
                }
            }
            if let Some(frames) = &update.partial_tile {
                if frames.is_empty() {
                    tx.execute("DELETE FROM partial_tile", [])?;
                } else {
                    tx.execute("INSERT OR REPLACE INTO partial_tile VALUES(1, ?)", [frames])?;
                }
            }
            changed(tx.execute(
                "UPDATE head SET checkpoint=?, size=?, roots=?, freshness=?, verified_at=?, deferred_lag=0
                 WHERE singleton=1",
                params![
                    update.checkpoint,
                    update.frontier.size().to_be_bytes(),
                    update.frontier.roots().as_flattened(),
                    status(update.freshness),
                    update.last_verified_sync_time.map(u64::to_be_bytes),
                ],
            )?)
        })
    }
}
