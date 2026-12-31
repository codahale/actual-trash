//! Actual Trash key distribution services and durable state.
//!
//! [validating] verifies directory updates and records witness decisions.
//! [storage] provides separate transactional indexes for logs and directories.
//!
//! A [LogStore] holds exclusive ownership of an append-only journal. Clone
//! the handle for concurrent requests. Opening replays the history and may
//! discard one interrupted append. [audit_log] strictly checks a read-only
//! snapshot against trusted public pins. After [Error::JournalCommit], stop
//! the service and establish storage health before reopening.
//!
//! A [WitnessStore] owns two files with alternating slots. Keep the independent
//! record outside the primary backup's restore domain. Stop on a storage failure
//! and establish storage health before reopening. Use canonical paths in
//! trusted local directories. Older backups may roll back state.
//!
//! Signing callbacks take the message followed by the domain separation
//! context. Supply a hedged ML-DSA-87 signer and return None on failure.
//! Secret keys never enter the stores.
#![forbid(unsafe_code)]

mod admission;
pub mod https;
mod log_store;
pub mod provision;
pub mod publication;
mod service;
mod slots;
pub mod storage;
pub mod validating;
pub use service::{LogService, WitnessService};
mod witness_store;

pub use log_store::{LogStore, Replay, Report, audit_log};
pub use witness_store::WitnessStore;

use actual_trash_keys::{checkpoint, log};
use std::{
    fmt,
    fs::{File, OpenOptions},
    io,
    path::Path,
};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Database(redb::Error),
    /// An append may or may not have reached stable storage.
    JournalCommit(io::Error),
    JournalStopped,
    /// An I/O or consistency failure disabled this witness store.
    WitnessStopped,
    Schema,
    Configuration,
    /// Ordinary admission requires a valid submission credential.
    Unauthorized,
    /// The admission window is full. Delay in seconds until the next window.
    RateLimited(u64),
    Exhausted,
    ReplayHalted,
    Corrupt,
    /// Location and cause of a failure during full log verification.
    Audit(String),
    /// The stored state disagrees with the independent rollback record.
    Rollback,
    /// A competing writer changed the expected records.
    Stale,
    Signing,
    Log(log::Error),
    Witness(checkpoint::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Io(e) => return e.fmt(f),
            Self::Database(e) => return write!(f, "database error ({e})"),
            Self::WitnessStopped => "witness stopped after storage failure",
            Self::JournalCommit(e) => return write!(f, "unconfirmed journal commit ({e})"),
            Self::JournalStopped => "journal stopped after storage failure",
            Self::Schema => "unsupported storage format",
            Self::Configuration => "store belongs to a different role, key or witness policy",
            Self::Unauthorized => "submission credential required",
            Self::RateLimited(delay) => {
                return write!(f, "admission limited, retry in {delay} seconds");
            }
            Self::ReplayHalted => "directory replay halted, operator recovery required",
            Self::Exhausted => "log index exhausted",
            Self::Corrupt => "inconsistent stored protocol state",
            Self::Audit(message) => return write!(f, "log audit failed at {message}"),
            Self::Rollback => "rollback or inconsistent durable state, signing disabled",
            Self::Stale => "durable state changed",
            Self::Signing => "signer unavailable",
            Self::Log(e) => return e.fmt(f),
            Self::Witness(e) => return e.fmt(f),
        })
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) | Self::JournalCommit(e) => Some(e),
            Self::Database(e) => Some(e),
            Self::Log(e) => Some(e),
            Self::Witness(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

macro_rules! database_error {
    ($($kind:ty),+) => {
        $(impl From<$kind> for Error {
            fn from(e: $kind) -> Self { Self::Database(e.into()) }
        })+
    };
}

database_error!(
    redb::DatabaseError,
    redb::TableError,
    redb::StorageError,
    redb::TransactionError,
    redb::CommitError
);

impl From<actual_trash_keys::directory::Error> for Error {
    fn from(_: actual_trash_keys::directory::Error) -> Self {
        Self::Corrupt
    }
}

impl From<actual_trash_keys::tlog::Error> for Error {
    fn from(_: actual_trash_keys::tlog::Error) -> Self {
        Self::Corrupt
    }
}

impl From<log::Error> for Error {
    fn from(e: log::Error) -> Self {
        Self::Log(e)
    }
}

impl From<checkpoint::Error> for Error {
    fn from(e: checkpoint::Error) -> Self {
        Self::Witness(e)
    }
}

// Lock a separate, empty file so readers can still open the data on Windows.
struct Ownership(File);

impl Ownership {
    fn acquire(canonical: &Path) -> io::Result<Self> {
        let mut name = canonical.as_os_str().to_owned();
        name.push(".lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(name)?;
        file.try_lock().map_err(io::Error::from)?;
        Ok(Self(file))
    }
}

impl Drop for Ownership {
    fn drop(&mut self) {
        // A concurrent fork can retain the file description past close.
        let _ = self.0.unlock();
    }
}

fn sync_parent(parent: &Path) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_BACKUP_SEMANTICS allows a writable directory handle.
        opts.write(true).custom_flags(0x0200_0000);
    }
    opts.open(parent)?.sync_all()
}

// Keep the underlying storage error across the core's boolean commit callbacks.
fn persist<T, E: Into<Error>>(
    run: impl FnOnce(&mut dyn FnMut(Result<()>) -> bool) -> std::result::Result<T, E>,
) -> Result<T> {
    let mut failure = None;
    let result = run(&mut |write| {
        failure = write.err();
        failure.is_none()
    });
    match failure {
        Some(e) => Err(e),
        None => result.map_err(Into::into),
    }
}
