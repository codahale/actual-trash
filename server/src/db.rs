use crate::{Error, Result};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use std::{fs::File, path::Path, time::Duration};

fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA synchronous = FULL;
         PRAGMA fullfsync = ON;",
    )?;
    Ok(db)
}

/// Never initialize an existing file, including a truncated database.
pub fn create(
    path: &Path,
    role: &str,
    binding: &[u8],
    init: impl FnOnce(&Connection) -> Result<()>,
) -> Result<Connection> {
    File::create_new(path)?;
    let db = connect(path)?;
    let mode: String = db.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    if mode != "wal" {
        return Err(Error::Schema);
    }
    let tx = write(&db)?;
    tx.execute_batch(
        "PRAGMA user_version = 1;
        CREATE TABLE configuration (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            role TEXT NOT NULL, binding BLOB NOT NULL
        ) STRICT;",
    )?;
    tx.execute(
        "INSERT INTO configuration VALUES(1, ?, ?)",
        params![role, binding],
    )?;
    init(&tx)?;
    commit(tx)?;
    Ok(db)
}

pub fn open(path: &Path, role: &str, binding: &[u8]) -> Result<Connection> {
    let db = connect(path)?;
    let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if version != 1 || mode != "wal" {
        return Err(Error::Schema);
    }
    let matches: bool = db.query_row(
        "SELECT role = ? AND binding = ? FROM configuration WHERE singleton = 1",
        params![role, binding],
        |r| r.get(0),
    )?;
    if !matches {
        return Err(Error::Configuration);
    }
    Ok(db)
}

pub fn write(db: &Connection) -> Result<Transaction<'_>> {
    Ok(Transaction::new_unchecked(
        db,
        TransactionBehavior::Immediate,
    )?)
}

pub fn commit(tx: Transaction<'_>) -> Result<()> {
    tx.commit().map_err(Error::CommitUnknown)
}

pub fn changed(count: usize) -> Result<()> {
    (count == 1).ok_or(Error::Stale)
}
