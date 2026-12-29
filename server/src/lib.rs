//! SQLite storage for the Actual Trash log and blind witnesses (KEYS.md §§5–7).
//!
//! Each [LogStore] or [WitnessStore] uses one database in a trusted local
//! directory. Create it explicitly, then reopen with the same configuration.
//! Each handle owns a connection. Use separate handles for concurrent requests.
//! Each database uses SQLite WAL with full synchronization. Leave the
//! database, WAL and lock files in place while handles are open. Use one
//! canonical local path per database across all processes. A restored older
//! backup can roll back protocol state. Initialization never resets a file
//! left behind by a failed create.
//!
//! After [Error::CommitUnknown], close the handle and reopen the store.
//! Inspect the recovered identity, publication or witness state before retrying.
//! Reopening authenticates the stored checkpoints. It assumes trusted local
//! storage for the identity index and event history. Use [audit_log] for
//! a read-only check of the entire history against trusted public pins.
//!
//! Signing callbacks take the message followed by the domain separation
//! context. Supply a hedged ML-DSA-87 signer and return None on failure.
//! Secret keys never enter the database.
#![forbid(unsafe_code)]

mod admission;
mod db;
pub mod https;
mod log_store;
pub mod provision;
pub mod publication;
mod record;
mod service;
pub use service::{LogService, WitnessService};
mod witness_store;

pub use log_store::{LogStore, audit_log};
pub use witness_store::WitnessStore;

use actual_trash_keys::{checkpoint, log};
use std::{fmt, io};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Sql(rusqlite::Error),
    /// The commit was not confirmed. Reopen and inspect durable state before retrying.
    CommitUnknown(rusqlite::Error),
    Schema,
    Configuration,
    /// Ordinary admission requires a valid submission credential.
    Unauthorized,
    /// The admission window is full. Delay in seconds until the next window.
    RateLimited(u64),
    Corrupt,
    /// Location and cause of a failure during full log verification.
    Audit(String),
    /// The witness database disagrees with its independent signing record.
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
            Self::Sql(e) => return e.fmt(f),
            Self::CommitUnknown(e) => return write!(f, "unconfirmed SQLite commit ({e})"),
            Self::Schema => "unsupported database schema",
            Self::Configuration => "database belongs to a different role, key or witness policy",
            Self::Unauthorized => "submission credential required",
            Self::RateLimited(delay) => {
                return write!(f, "admission limited, retry in {delay} seconds");
            }
            Self::Corrupt => "inconsistent stored protocol state",
            Self::Audit(message) => return write!(f, "log audit failed at {message}"),
            Self::Rollback => "witness checkpoint rollback or inconsistency, signing disabled",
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
            Self::Io(e) => Some(e),
            Self::Sql(e) | Self::CommitUnknown(e) => Some(e),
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

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sql(e)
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
