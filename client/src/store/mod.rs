//! Durable public key state and local audit records for KEYS.md §8.
//!
//! Use one database in a private, trusted local directory. Create it once,
//! then reopen it with the locally pinned [Deployment]. A [ClientStore]
//! owns one in-memory client and one SQLite connection. Use separate handles
//! for concurrent callers. Reopen after [Error::Stale] or [Error::CommitUnknown]
//! and inspect the recovered state before retrying a publication.
//! SQLite calls, including commits in the async sync methods, are synchronous.
//!
//! The database contains sensitive metadata, including which identities are
//! yours, in plaintext. It holds no private keys or contact names. Keep the
//! corresponding decryption keys durable **before** authorizing a Publish.
//! Key retention, secure deletion and the local clock belong to the application.
//!
//! Preserve the WAL with the database and take consistent backups. Opening
//! authenticates the checkpoint and verifies the frontier. It trusts the
//! local reduced map and audit history. Restoring an older complete backup
//! can erase revocations, authorization history and alerts undetectably.

mod db;
mod restore;

use actual_trash_keys::{
    EncapsulationKey1024, Identity, VerifyingKey87,
    checkpoint::WitnessPolicy,
    client::{self, Client, CrossCheck, Ingestion, Report},
    tlog::Hash,
};
use db::{Database, changed};
use rusqlite::params;
use std::{fmt, io, path::Path};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    AlreadyExists,
    Uninitialized,
    Schema,
    Configuration,
    Corrupt,
    Stale,
    /// The transaction outcome is unknown. Close and reopen the store.
    CommitUnknown(rusqlite::Error),
    Io(io::Error),
    Sql(rusqlite::Error),
    Protocol(client::Error),
    #[cfg(feature = "sync")]
    Sync(crate::sync::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlreadyExists => "client database already exists",
            Self::Uninitialized => "client database is missing or uninitialized",
            Self::Schema => "unsupported client database schema",
            Self::Configuration => "invalid or mismatched pinned deployment",
            Self::Corrupt => "inconsistent client records",
            Self::Stale => "client state changed, reopen the store",
            Self::CommitUnknown(e) => return write!(f, "unconfirmed client commit ({e})"),
            Self::Io(e) => return e.fmt(f),
            Self::Sql(e) => return e.fmt(f),
            Self::Protocol(e) => return e.fmt(f),
            #[cfg(feature = "sync")]
            Self::Sync(e) => return e.fmt(f),
        })
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Sql(e) | Self::CommitUnknown(e) => Some(e),
            Self::Protocol(e) => Some(e),
            #[cfg(feature = "sync")]
            Self::Sync(e) => Some(e),
            _ => None,
        }
    }
}

impl From<client::Error> for Error {
    fn from(e: client::Error) -> Self {
        Self::Protocol(e)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        use rusqlite::{Error as Sql, ErrorCode};
        match e {
            Sql::QueryReturnedNoRows
            | Sql::InvalidColumnType(..)
            | Sql::FromSqlConversionFailure(..) => Self::Corrupt,
            Sql::SqliteFailure(ref err, _)
                if matches!(
                    err.code,
                    ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase
                ) =>
            {
                Self::Corrupt
            }
            _ => Self::Sql(e),
        }
    }
}

/// Pinned public verification keys and HTTPS base URLs supplied locally.
/// Witness order is immaterial. Changing a key, endpoint, threshold or
/// compromise bound requires an explicit policy transition outside this API.
#[derive(Clone)]
pub struct Deployment<'a> {
    pub log: (&'a VerifyingKey87, &'a str),
    pub witnesses: Vec<(&'a VerifyingKey87, &'a str)>,
    pub threshold: usize,
    pub faults: usize,
}

impl<'a> Deployment<'a> {
    fn policy(&self) -> Result<WitnessPolicy<'a>> {
        WitnessPolicy::new(
            self.witnesses.iter().map(|p| p.0),
            self.threshold,
            self.faults,
        )
        .map_err(|_| Error::Configuration)
    }

    fn binding(&self) -> Result<Vec<u8>> {
        let mut witnesses = self.witnesses.clone();
        witnesses.sort_by_cached_key(|p| Identity::from(p.0));
        let mut bytes = Vec::new();
        for n in [self.threshold, self.faults, witnesses.len()] {
            bytes.extend_from_slice(&(n as u64).to_be_bytes());
        }
        for (vk, url) in std::iter::once(self.log).chain(witnesses) {
            let host = url
                .strip_prefix("https://")
                .and_then(|s| s.split('/').next())
                .ok_or(Error::Configuration)?;
            if host.is_empty()
                || host.contains('@')
                || url.ends_with('/')
                || url.contains(['?', '#'])
                || url.contains(char::is_whitespace)
            {
                return Err(Error::Configuration);
            }
            bytes.extend_from_slice(vk.as_bytes());
            bytes.extend_from_slice(&(url.len() as u64).to_be_bytes());
            bytes.extend_from_slice(url.as_bytes());
        }
        Ok(bytes)
    }
}

/// A durable client. All mutations pass through a generation-checked write.
pub struct ClientStore<'a> {
    db: Database,
    client: Client<'a>,
    #[cfg(feature = "sync")]
    deployment: Deployment<'a>,
}

impl<'a> ClientStore<'a> {
    /// Refuse to replace any existing path, even an empty or invalid file.
    pub fn create(path: impl AsRef<Path>, deployment: Deployment<'a>) -> Result<Self> {
        let client = Client::new(deployment.log.0, deployment.policy()?);
        let db = Database::create(path.as_ref(), &deployment.binding()?)?;
        Ok(Self {
            db,
            client,
            #[cfg(feature = "sync")]
            deployment,
        })
    }

    /// Read a consistent snapshot and verify it against the supplied pins.
    pub fn open(path: impl AsRef<Path>, deployment: Deployment<'a>) -> Result<Self> {
        let policy = deployment.policy()?;
        let (db, snapshot) =
            Database::open(path.as_ref(), &deployment.binding()?, policy.threshold())?;
        let client =
            Client::restore(deployment.log.0, policy, snapshot).map_err(|_| Error::Corrupt)?;
        Ok(Self {
            db,
            client,
            #[cfg(feature = "sync")]
            deployment,
        })
    }

    /// Read a snapshot for offline Messages operations. Detect concurrent
    /// updates at the point of acquisition, without holding a read lock.
    pub fn client(&self) -> Result<&Client<'a>> {
        self.db.check()?;
        Ok(&self.client)
    }

    /// Registration never replaces an existing owner's history.
    pub fn register_own(
        &mut self,
        id: Identity,
        active: Option<Box<EncapsulationKey1024>>,
    ) -> Result<()> {
        if self.client()?.snapshot().own.contains_key(&id) {
            return Ok(());
        }
        self.db.write(|tx| {
            changed(tx.execute(
                "INSERT INTO owners(id,active) VALUES(?,?)",
                params![id.as_bytes(), active.as_ref().map(|key| key.as_bytes())],
            )?)
        })?;
        self.client.register_own(id, active);
        Ok(())
    }

    /// Persist the signed bytes and append the exact leaf to the owner's audit
    /// history. Superseding a pending publication retains its authorization.
    pub fn authorize_publish(&mut self, raw: &[u8]) -> Result<()> {
        self.db.check()?;
        let mut saved = Ok(());
        let result = self.client.authorize_publish(raw, |id, pending| {
            saved = self.db.authorize(id, pending, raw);
            saved.is_ok()
        });
        saved?;
        Ok(result?)
    }

    /// Retrieve the exact pending bytes. A retry can still receive a conflict
    /// if the log already admitted the event. Freshen to check inclusion.
    pub fn pending_publish(&self, id: Identity) -> Result<Option<Vec<u8>>> {
        let view = self.db.read()?;
        let Some(owner) = self.client.snapshot().own.get(&id) else {
            return Err(client::Error::UnknownOwner.into());
        };
        let raw: Option<Vec<u8>> = view.query_row(
            "SELECT pending FROM owners WHERE id = ?",
            [id.as_bytes()],
            |r| r.get(0),
        )?;
        if raw.as_deref().map(actual_trash_keys::leaf_hash)
            != owner.pending.as_ref().map(|p| p.leaf_hash)
        {
            return Err(Error::Corrupt);
        }
        Ok(raw)
    }

    /// Acknowledge only the specified event. This never authorizes its hash.
    pub fn review(&mut self, id: Identity, index: u64) -> Result<Option<Hash>> {
        let Some(&leaf) = self
            .client()?
            .snapshot()
            .own
            .get(&id)
            .and_then(|own| own.unreviewed.get(&index))
        else {
            return Ok(None);
        };
        self.db.write(|tx| {
            changed(tx.execute(
                "DELETE FROM alerts WHERE owner = ? AND idx = ? AND leaf = ?",
                params![id.as_bytes(), index.to_be_bytes(), leaf],
            )?)
        })?;
        Ok(self.client.review(id, index))
    }

    /// An imported revocation survives log omissions and all later syncs.
    pub fn import_revoke(&mut self, raw: &[u8]) -> Result<Identity> {
        self.db.check()?;
        let mut saved = Ok(());
        let result = self.client.import_revoke_with(raw, |id| {
            saved = self.db.write(|tx| {
                changed(tx.execute(
                    "INSERT INTO imported VALUES(?) ON CONFLICT(id) DO UPDATE SET id=excluded.id",
                    [id.as_bytes()],
                )?)
            });
            saved.is_ok()
        });
        saved?;
        Ok(result?)
    }

    /// Replay caller-supplied data through the sans-IO protocol and commit the
    /// authenticated update. The callback runs outside the write transaction.
    pub fn ingest(
        &mut self,
        checkpoint: &[u8],
        now: u64,
        prepare: impl for<'b> FnOnce(
            CrossCheck<'b>,
        ) -> std::result::Result<Ingestion<'b>, client::Error>,
    ) -> Result<Report> {
        let old_size = self.client()?.snapshot().frontier.size();
        let ingestion = prepare(self.client.begin(checkpoint)?)?;
        let mut saved = Ok(());
        let result = ingestion.commit(now, |update, report| {
            saved = self.db.apply(old_size, update, report);
            saved.is_ok()
        });
        saved?;
        Ok(result?)
    }
}

#[cfg(feature = "sync")]
impl ClientStore<'_> {
    /// Construct the transport from the bound origins and locally supplied TLS roots.
    pub fn network(&self, roots: &[u8]) -> Result<crate::sync::Network> {
        use crate::sync::{Endpoint, Network};
        let peer = |(key, url): (&VerifyingKey87, &str)| -> Result<(Identity, Endpoint)> {
            Ok((
                Identity::from(key),
                url.parse().map_err(|_| Error::Configuration)?,
            ))
        };
        let config = &self.deployment;
        let peers = config
            .witnesses
            .iter()
            .copied()
            .map(peer)
            .collect::<Result<Vec<_>>>()?;
        Network::new(peer(config.log)?, peers, roots).map_err(Error::Sync)
    }

    /// No SQLite transaction is held during HTTPS. Discard a stale sync
    /// rather than overwriting a concurrent review or revocation.
    pub async fn freshen(
        &mut self,
        roots: &[u8],
        remaining: &mut u64,
        now: impl FnOnce() -> u64,
    ) -> Result<crate::sync::SyncReport> {
        use crate::sync::Change;
        let old_size = self.client()?.snapshot().frontier.size();
        let network = self.network(roots)?;
        let mut saved = Ok(());
        let result = network
            .freshen(&mut self.client, remaining, now, |change| {
                saved = match change {
                    Change::Commit(update, report) => self.db.apply(old_size, update, report),
                    Change::Deferred(status) => self.db.defer(status),
                };
                saved.is_ok()
            })
            .await;
        saved?;
        result.map_err(Error::Sync)
    }

    /// Save the authorization and pending event before opening the connection.
    /// A failed or cancelled request can still have been admitted by the log.
    pub async fn publish(&mut self, roots: &[u8], raw: &[u8]) -> Result<crate::sync::Admission> {
        self.db.check()?;
        let network = self.network(roots)?;
        let mut saved = Ok(());
        let result = network
            .publish(&mut self.client, raw, |id, pending| {
                saved = self.db.authorize(id, pending, raw);
                saved.is_ok()
            })
            .await;
        saved?;
        result.map_err(Error::Sync)
    }
}
