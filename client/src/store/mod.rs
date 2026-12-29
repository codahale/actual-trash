//! Durable client keys, contacts and audit records for KEYS.md §8.
//!
//! Use one database in a private, trusted local directory. Create it once,
//! then reopen it with the locally pinned [Deployment]. A [ClientStore]
//! owns one in-memory client and one SQLite connection. Use separate handles
//! for concurrent callers. Reopen after [Error::Stale] or [Error::CommitUnknown]
//! and inspect the recovered state before retrying a publication.
//! SQLite calls, including commits in the async sync methods, are synchronous.
//!
//! **Temporary plaintext storage during development.** The database, WAL and backups can
//! contain signing seeds, decryption seeds and private contacts. Protect the
//! whole directory. New databases use mode 0600 on Unix. Pruning removes
//! keys from future views. It cannot securely erase SQLite buffers, old
//! pages, snapshots, backups or keys held by existing readers.
//!
//! Hardware identities store a public key and a device reference. Treat
//! Secure Enclave representations as private, device-bound data. Opening
//! a store never accesses hardware. Use [ClientStore::prepare_publish]
//! for locally managed keys and [ClientStore::local] for offline operations.
//!
//! Preserve the WAL with the database and take consistent backups. Opening
//! authenticates the checkpoint and verifies the frontier. It trusts the
//! local reduced map and audit history. Restoring an older complete backup
//! can erase revocations, authorization history and alerts undetectably.
//!
//! ```
//! use actual_trash_client::{Mode, store::{ClientStore, Deployment, Publication}};
//! use actual_trash_messages::SigningKey87;
//!
//! // Disposable test deployment. Production pins come from local configuration.
//! let dir = tempfile::tempdir()?;
//! let log = SigningKey87::from_seed(&[3; 32]).unwrap();
//! let pins = Deployment {
//!     log: (log.verifying_key(), "https://log.test"),
//!     witnesses: vec![], threshold: 0, faults: 0,
//! };
//! let path = dir.path().join("client.db");
//! let mut store = ClientStore::create(&path, pins.clone())?;
//! let me = store.generate_identity()?;
//! let signer = store.signer(me)?;
//! let certificate = store.revoke_certificate(signer.software()?)?; // Keep this offline.
//! let publish = store.prepare_publish(signer.software()?, Publication::Rotate)?;
//! drop(store);
//!
//! // Reuse the saved event for submission. Freshen separately to confirm it.
//! let store = ClientStore::open(&path, pins)?;
//! assert_eq!(store.pending_publish(me)?, Some(publish));
//! let local = store.local()?;
//! let view = local.messages(Mode::Interactive, 10, 30);
//! let signed = view.sign(local.signer(me)?.software()?, b"file".as_slice())?;
//! assert_eq!(signed.report.signer, me);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod db;
#[cfg(all(test, feature = "sync"))]
mod lag_tests;
mod local;
mod restore;

pub use local::{Local, Publication, SecureEnclaveKey, StoredSigner, valid_piv_slot};

use actual_trash_keys::{
    EncapsulationKey1024, Identity, Revocation, VerifyingKey87,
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
    MissingSigningKey,
    MissingReceiver,
    InvalidHardwareKey,
    SigningKeyConflict,
    NoPendingPublication,
    OperatorKey,
    KeyMismatch,
    InvalidNickname,
    ContactConflict,
    Randomness,
    Cryptography,
    Signing(&'static str),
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
            Self::InvalidHardwareKey => "invalid hardware signing key reference",
            Self::SigningKeyConflict => "identity already has a different signing key binding",
            Self::MissingReceiver => "no matching local decryption key",
            Self::MissingSigningKey => "no local signing key for this identity",
            Self::NoPendingPublication => "no pending publication",
            Self::OperatorKey => "cannot import a pinned log or witness key as a user identity",
            Self::KeyMismatch => "decryption key does not match the local publication",
            Self::InvalidNickname => "invalid contact nickname",
            Self::ContactConflict => "contact binding differs from the requested identity",
            Self::Randomness => "could not generate fresh key material",
            Self::Signing(reason) => reason,
            Self::Cryptography => "key generation or signing failed",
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

#[cfg(feature = "sync")]
impl From<crate::sync::Error> for Error {
    fn from(e: crate::sync::Error) -> Self {
        Self::Sync(e)
    }
}

// The protocol calls its boolean persistence callback at most once. Preserve
// the storage error, including an uncertain commit, across sync and async calls.
#[derive(Default)]
struct Commit(Option<Error>);

impl Commit {
    fn save(&mut self, write: Result<()>) -> bool {
        self.0 = write.err();
        self.0.is_none()
    }

    fn finish<T>(self, result: std::result::Result<T, impl Into<Error>>) -> Result<T> {
        match self.0 {
            Some(error) => Err(error),
            None => result.map_err(Into::into),
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        use rusqlite::{Error as Sql, ErrorCode};
        match e {
            Sql::QueryReturnedNoRows
            | Sql::Utf8Error(..)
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
    /// Validate the public witness pins without opening a database.
    pub fn policy(&self) -> Result<WitnessPolicy<'a>> {
        let policy = WitnessPolicy::new(
            self.witnesses.iter().map(|p| p.0),
            self.threshold,
            self.faults,
        )
        .map_err(|_| Error::Configuration)?;
        policy
            .check_log(self.log.0)
            .map_err(|_| Error::Configuration)?;
        Ok(policy)
    }

    fn binding(&self) -> Result<Vec<u8>> {
        let mut witnesses = self.witnesses.clone();
        witnesses.sort_by_cached_key(|p| Identity::from(p.0));
        let mut bytes = Vec::new();
        for n in [self.threshold, self.faults, witnesses.len()] {
            bytes.extend_from_slice(&(n as u64).to_be_bytes());
        }
        for (vk, url) in std::iter::once(self.log).chain(witnesses) {
            // Validate like the transport, but bind the exact configured bytes.
            url.parse::<actual_trash_https::Endpoint>()
                .map_err(|_| Error::Configuration)?;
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
        let (db, client, _) = Database::open(path.as_ref(), &deployment)?;
        Ok(Self {
            db,
            client,
            #[cfg(feature = "sync")]
            deployment,
        })
    }

    /// Run one offline operation using the keys and contacts validated at open.
    /// No transaction is held during the callback. Drop the keys on return.
    pub fn with_local<T>(
        path: impl AsRef<Path>,
        deployment: Deployment<'a>,
        run: impl FnOnce(&Local<'_>) -> T,
    ) -> Result<T> {
        let (db, client, records) = Database::open(path.as_ref(), &deployment)?;
        db.check()?;
        drop(db);
        Ok(run(&Local {
            client: &client,
            records,
        }))
    }

    /// Read a snapshot for offline Messages operations. Detect concurrent
    /// updates at the point of acquisition, without holding a read lock.
    pub fn client(&self) -> Result<&Client<'a>> {
        self.db.check()?;
        Ok(&self.client)
    }

    fn check_recovery(&self, id: Identity) -> Result<()> {
        let state = self.client()?.snapshot();
        // The reduced identity map omits standalone-valid publications that
        // failed a transition. Only owners tracked during replay have alerts.
        if state.frontier.size() != 0 && !state.own.contains_key(&id) {
            return Err(client::Error::AlreadyIngested.into());
        }
        Ok(())
    }

    /// Register an external owner before ingesting events. Repeating a
    /// registration never replaces an existing owner's history.
    pub fn register_own(
        &mut self,
        id: Identity,
        active: Option<Box<EncapsulationKey1024>>,
    ) -> Result<()> {
        self.check_recovery(id)?;
        if self.client.snapshot().own.contains_key(&id) {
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
    /// For external storage, durably save the decryption key first. To store
    /// it locally in the same transaction use [Self::authorize_with_key].
    pub fn authorize_publish(&mut self, raw: &[u8]) -> Result<()> {
        self.authorize(raw, None)
    }

    fn authorize(
        &mut self,
        raw: &[u8],
        key: Option<&actual_trash_keys::DecapsulationKey1024>,
    ) -> Result<()> {
        self.db.check()?;
        let mut commit = Commit::default();
        let result = self.client.authorize_publish(raw, |id, pending| {
            commit.save(self.db.authorize(id, pending, raw, key))
        });
        commit.finish(result)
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

    /// Merge an independently trusted backup before replay from genesis.
    pub fn import_authorizations(&mut self, id: Identity, backup: &[u8]) -> Result<usize> {
        self.db.check()?;
        let mut commit = Commit::default();
        let result = self.client.import_authorizations(id, backup, |hashes| {
            commit.save(self.db.write(|tx| {
                let mut insert = tx.prepare("INSERT INTO authorized VALUES(?, ?)")?;
                for hash in hashes {
                    changed(insert.execute(params![id.as_bytes(), hash])?)?;
                }
                Ok(())
            }))
        });
        commit.finish(result)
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
        self.import_certificate(&Revocation::verify(raw).map_err(client::Error::from)?)
    }

    /// Import a verified certificate locally without sending it to the log.
    pub fn import_certificate(&mut self, certificate: &Revocation<'_>) -> Result<Identity> {
        let mut commit = Commit::default();
        let result = self.client.import_revoke_with(certificate, |id| {
            commit.save(self.db.write(|tx| {
                changed(tx.execute(
                    "INSERT INTO imported VALUES(?) ON CONFLICT(id) DO UPDATE SET id=excluded.id",
                    [id.as_bytes()],
                )?)
            }))
        });
        commit.finish(result)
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
        self.db.check()?;
        let ingestion = prepare(self.client.begin(checkpoint)?)?;
        let mut commit = Commit::default();
        let result = ingestion.commit(now, |update| commit.save(self.db.apply(update)));
        commit.finish(result)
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
        Ok(Network::new(peer(config.log)?, peers, roots)?)
    }

    /// No SQLite transaction is held during HTTPS. Discard a stale sync
    /// rather than overwriting a concurrent review or revocation. A failure
    /// includes the original storage or network error and observed witness warnings.
    pub async fn freshen(
        &mut self,
        roots: &[u8],
        remaining: &mut u64,
        now: impl FnOnce() -> u64,
    ) -> crate::sync::SyncResult<Error> {
        use crate::sync::{Change, SyncFailure};
        self.db.check()?;
        let network = self.network(roots)?;
        let mut commit = Commit::default();
        let result = network
            .freshen(&mut self.client, remaining, now, |change| {
                commit.save(match change {
                    Change::Commit(update) => self.db.apply(update),
                    Change::Deferred(status) => self.db.defer(status),
                })
            })
            .await;
        result.map_err(|failure| SyncFailure {
            error: commit.0.unwrap_or_else(|| Error::Sync(failure.error)),
            warnings: failure.warnings,
        })
    }

    fn submission_network(
        &self,
        roots: &[u8],
        token: Option<crate::sync::SubmissionToken>,
    ) -> Result<crate::sync::Network> {
        let network = self.network(roots)?;
        Ok(match token {
            Some(token) => network.with_submission_token(token),
            None => network,
        })
    }

    /// Send the exact event saved by [Self::prepare_publish] or a prior
    /// authorization. A retry never replaces the event or changes retention.
    pub async fn submit_pending(
        &self,
        roots: &[u8],
        id: Identity,
        token: Option<crate::sync::SubmissionToken>,
    ) -> Result<crate::sync::Admission> {
        // The checked snapshot binds the bytes to the already verified leaf.
        // A subsequent sync or local import may have made it ineligible.
        let raw = self
            .pending_publish(id)?
            .ok_or(Error::NoPendingPublication)?;
        if self.client.is_revoked(id) {
            return Err(client::Error::Revoked.into());
        }
        actual_trash_keys::Event::parse(&raw)
            .and_then(|event| event.precheck(self.client.snapshot().identities.get(&id)))
            .map_err(client::Error::from)?;
        let network = self.submission_network(roots, token)?;
        self.db.check()?;
        Ok(crate::sync::submit(&network, &raw).await?)
    }

    /// Save the authorization and pending event before opening the connection.
    /// A failed or cancelled request can still have been admitted by the log.
    pub async fn publish(&mut self, roots: &[u8], raw: &[u8]) -> Result<crate::sync::Admission> {
        self.publish_with_token(roots, raw, None).await
    }

    /// Publish using an optional deployment credential. Only the signed
    /// event and its authorization are persisted, never the credential.
    pub async fn publish_with_token(
        &mut self,
        roots: &[u8],
        raw: &[u8],
        token: Option<crate::sync::SubmissionToken>,
    ) -> Result<crate::sync::Admission> {
        self.db.check()?;
        let network = self.submission_network(roots, token)?;
        let mut commit = Commit::default();
        let result = network
            .publish(&mut self.client, raw, |id, pending| {
                commit.save(self.db.authorize(id, pending, raw, None))
            })
            .await;
        commit.finish(result)
    }
}
