//! Actual Trash key distribution services and durable state.
//!
//! [validating] verifies directory updates and records witness decisions.
//! [storage] provides separate transactional indexes for logs and directories.
//!
//! A [storage::log::Log] admits events and publishes certified prefixes.
//! A [storage::directory::Replica] replays the published history independently.
//! Keep each log and witness rollback record outside its primary backup's
//! restore domain. Recover the exact latest state before resuming signing.
#![forbid(unsafe_code)]

pub mod https;
pub mod provision;
mod slots;
pub mod storage;
pub mod validating;

use actual_trash_keys::certificate;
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
    Sqlite(rusqlite::Error),
    /// An I/O or consistency failure disabled this witness store.
    WitnessStopped,
    Schema,
    Configuration,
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
    Verification(certificate::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Io(e) => return e.fmt(f),
            Self::Sqlite(e) => return write!(f, "SQLite error ({e})"),
            Self::Database(e) => return write!(f, "database error ({e})"),
            Self::WitnessStopped => "witness signing halted",
            Self::Schema => "unsupported storage format",
            Self::Configuration => "store belongs to a different role, key or witness policy",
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
            Self::Verification(e) => return e.fmt(f),
        })
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Database(e) => Some(e),
            Self::Sqlite(e) => Some(e),
            Self::Verification(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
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

impl From<certificate::Error> for Error {
    fn from(e: certificate::Error) -> Self {
        Self::Verification(e)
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
