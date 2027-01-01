//! Serialized writes, independent readers and WAL maintenance.
use crate::{Error, Result};
use rusqlite::{Connection, OpenFlags};
use std::{
    ops::Deref,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

// Preserve the unsigned protocol order in SQLite's signed INTEGER space.
pub(super) const fn key(n: u64) -> i64 {
    (n as i64) ^ i64::MIN
}
pub(super) const fn number(k: i64) -> u64 {
    (k ^ i64::MIN) as u64
}

fn connect(path: &Path, reader: bool) -> Result<Connection> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.busy_timeout(Duration::from_millis(100))?;
    let mode: String = db.query_row(
        if reader {
            "PRAGMA journal_mode"
        } else {
            "PRAGMA journal_mode=WAL"
        },
        [],
        |r| r.get(0),
    )?;
    if mode != "wal" {
        return Err(Error::Configuration);
    }
    for (name, value) in [
        ("synchronous", 2),
        ("fullfsync", 1),
        ("wal_autocheckpoint", 0),
        ("cache_size", if reader { -4096 } else { -8192 }),
        ("query_only", i32::from(reader)),
    ] {
        db.pragma_update(None, name, value)?;
        if db.pragma_query_one::<i32>(None, name)? != value {
            return Err(Error::Configuration);
        }
    }
    Ok(db)
}

struct Pool {
    slots: Arc<tokio::sync::Semaphore>,
    path: PathBuf,
    idle: Mutex<Vec<Connection>>,
    // A retained log snapshot can outlive the service. Closing its last
    // connection can still change the WAL, so hold ownership through close.
    _lock: crate::Ownership,
}

pub(crate) struct Read {
    _slot: tokio::sync::OwnedSemaphorePermit,
    pool: Arc<Pool>,
    connection: Option<Connection>,
}
impl Deref for Read {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.connection.as_ref().unwrap()
    }
}
impl Drop for Read {
    fn drop(&mut self) {
        let db = self.connection.take().unwrap();
        if db.execute_batch("ROLLBACK").is_ok() {
            let mut idle = self.pool.idle.lock().unwrap();
            if idle.len() < 4 {
                idle.push(db)
            }
        }
    }
}

pub(crate) struct Database {
    writer: Arc<Mutex<Connection>>,
    readers: Arc<Pool>,
    stop: mpsc::Sender<()>,
    worker: Option<JoinHandle<()>>,
}
impl Database {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let lock = crate::Ownership::acquire(path)?;
        let db = connect(path, false)?;
        if db.pragma_query_one::<String>(None, "integrity_check")? != "ok" {
            return Err(Error::Corrupt);
        }
        let checkpoint = connect(path, false)?;
        checkpoint.busy_timeout(Duration::ZERO)?;
        let writer = Arc::new(Mutex::new(db));
        let gate = writer.clone();
        let (stop, rx) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("sqlite-wal".into())
            .spawn(move || {
                let mut previous = None;
                while let Err(mpsc::RecvTimeoutError::Timeout) =
                    rx.recv_timeout(Duration::from_millis(250))
                {
                    if let Err(e) = maintain(&checkpoint, &gate, &mut previous) {
                        eprintln!("WAL checkpoint failed: {e}");
                    }
                }
            })?;
        Ok(Self {
            writer,
            readers: Arc::new(Pool {
                slots: Arc::new(tokio::sync::Semaphore::new(32)),
                path: path.into(),
                idle: Mutex::default(),
                _lock: lock,
            }),
            stop,
            worker: Some(worker),
        })
    }

    pub(crate) fn begin_read(&self) -> Result<Read> {
        let slot = self
            .readers
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::WouldBlock))?;
        let idle = self.readers.idle.lock().unwrap().pop();
        let db = match idle {
            Some(db) => db,
            None => connect(&self.readers.path, true)?,
        };
        // A deferred BEGIN alone doesn't choose a snapshot. Pin the WAL end
        // mark before leaving the log's independent-record gate.
        db.execute_batch("BEGIN; SELECT rootpage FROM sqlite_schema LIMIT 1;")?;
        Ok(Read {
            _slot: slot,
            pool: self.readers.clone(),
            connection: Some(db),
        })
    }
    pub(crate) fn begin_write(&self) -> Result<Write<'_>> {
        let db = self.writer.lock().map_err(|_| Error::Corrupt)?;
        db.execute_batch("BEGIN IMMEDIATE")?;
        Ok(Write(db))
    }
}
impl Drop for Database {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        let _ = self.worker.take().unwrap().join();
    }
}

fn checkpoint(db: &Connection, mode: &str) -> Result<(i32, i64, i64)> {
    let start = Instant::now();
    let (busy, frames, copied): (i32, i64, i64) =
        db.query_row(&format!("PRAGMA wal_checkpoint({mode})"), [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    let elapsed = start.elapsed();
    if busy != 0 || elapsed >= Duration::from_millis(100) || frames - copied >= 4096 {
        eprintln!("WAL {mode} {elapsed:?} busy={busy} frames={frames} copied={copied}");
    }
    Ok((busy, frames, copied))
}

// PASSIVE can run alongside a writer. RESTART also needs the SQLite
// writer lock, so only attempt it between transactions and never wait
// for readers. Skip idle databases after a successful checkpoint.
fn maintain(db: &Connection, writer: &Mutex<Connection>, previous: &mut Option<i64>) -> Result<()> {
    let version = db.pragma_query_one::<i64>(None, "data_version")?;
    if *previous == Some(version) {
        return Ok(());
    }
    for mode in ["PASSIVE", "RESTART"] {
        let _gate = if mode == "RESTART" {
            let Ok(guard) = writer.try_lock() else {
                return Ok(());
            };
            Some(guard)
        } else {
            None
        };
        let (busy, frames, copied) = checkpoint(db, mode)?;
        if busy != 0 || frames != copied {
            return Ok(());
        }
        if frames < 4096 {
            break;
        }
    }
    *previous = Some(version);
    Ok(())
}

pub(crate) struct Write<'a>(MutexGuard<'a, Connection>);
impl Deref for Write<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.0
    }
}
impl Write<'_> {
    pub(crate) fn commit(self) -> Result<()> {
        self.execute_batch("COMMIT")?;
        Ok(())
    }

    // Continuous replay can start the next write before a background
    // checkpoint finishes, preventing WAL reuse across many intervals.
    // Maintenance failure cannot undo an already committed cursor.
    pub(super) fn commit_replay(self) -> Result<()> {
        self.execute_batch("COMMIT")?;
        if let Err(e) = checkpoint(&self, "PASSIVE") {
            eprintln!("replay WAL checkpoint failed: {e}");
        }
        Ok(())
    }

    pub(crate) fn abort(self) -> Result<()> {
        self.execute_batch("ROLLBACK")?;
        Ok(())
    }
}
impl Drop for Write<'_> {
    fn drop(&mut self) {
        if !self.is_autocommit() {
            let _ = self.execute_batch("ROLLBACK");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn durable_writer_and_snapshot_isolation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("db");
        assert!(Database::open(&path).is_err());
        std::fs::File::create_new(&path)?;
        let db = Database::open(&path)?;
        let tx = db.begin_write()?;
        tx.execute_batch("CREATE TABLE keys(id INTEGER PRIMARY KEY) STRICT")?;
        tx.commit()?;
        let old = db.begin_read()?;
        assert!(old.execute("INSERT INTO keys VALUES(1)", []).is_err());
        let values = [0, 1, i64::MAX as u64, 1 << 63, u64::MAX];
        let tx = db.begin_write()?;
        for n in values {
            tx.execute("INSERT INTO keys VALUES(?)", [key(n)])?;
        }
        tx.commit()?;
        assert_eq!(
            old.query_row("SELECT count(*) FROM keys", [], |r| r.get::<_, u32>(0))?,
            0
        );
        drop(old);
        let tx = db.begin_write()?;
        tx.execute("DELETE FROM keys", [])?;
        tx.abort()?;
        drop(db);
        let db = Database::open(&path)?;
        let view = db.begin_read()?;
        let mut stmt = view.prepare("SELECT id FROM keys ORDER BY id")?;
        assert_eq!(
            stmt.query_map([], |r| r.get(0).map(number))?
                .collect::<rusqlite::Result<Vec<_>>>()?,
            values
        );
        Ok(())
    }
}
