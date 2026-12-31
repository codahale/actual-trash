//! Offline file operations with one consistent profile per operation (KEYS.md §8.3).
//!
//! Synchronize independently using the optional `sync` feature. Protect the
//! [thin] client store and its backups as **plaintext** secret keys. Surface
//! [Report] locally, including per-recipient freshness and receiver warnings.
//!
//! Whole-file output is staged in anonymous temporary files. Choose a trusted
//! temporary directory with enough room for the plaintext. Dropping a file
//! discards it but does not guarantee secure erasure. Surface the report in
//! the output callback. A failed copy can leave a verified prefix in the
//! writer, as can a later data error during streamed or ranged verification.
//!
//! ```
//! use actual_trash_client::{Messages, Mode, Sender, Signers, thin::{ClientStore,Deployment}};
//! use actual_trash_messages::SigningKey87;
//!
//! // Test keys and a local signing-only identity before first sync.
//! let log = SigningKey87::from_seed(&[1; 32]).unwrap();
//! let witness = SigningKey87::from_seed(&[2; 32]).unwrap();
//! let dir = tempfile::tempdir()?;
//! let mut store = ClientStore::create(dir.path().join("profile"), Deployment {
//!     log: (log.verifying_key(), "https://log.test"),
//!     witnesses: vec![witness.verifying_key()], threshold: 1, faults: 0,
//!     directories: vec!["https://directory.test"],
//! })?;
//! let id = store.generate_identity()?;
//! let stored = store.signer(id)?;
//! let messages = Messages::new(&store, Mode::Interactive, || Some(100), 30);
//! let file = b"release notes".as_slice();
//! let signed = messages.sign(stored.software()?, file)?;
//! let verified = messages.verify(Signers::Known, file, signed.value.as_slice())?;
//! assert_eq!(verified.value, file.len() as u64);
//! assert_eq!(verified.report.status, Sender::Unchecked);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
#![forbid(unsafe_code)]

mod signatures;
pub mod thin;

pub use signatures::Signers;
use std::{
    fmt,
    io::{self, Read, Seek, Write},
};

use actual_trash_messages::{
    DecapsulationKey1024, DecryptReader, Identities, Identity, PinnedSigner, Signer,
};
use thin::{ClientStore, Error as PolicyError, Status};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sender {
    Valid,
    Unchecked,
    Revoked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUse {
    Current,
    Pending,
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub id: Identity,
    pub status: Option<Status>,
    pub stale: bool,
}

/// Interactive use permits unchecked senders with an explicit status.
/// Automated use excludes revoked message senders, withholds unchecked input
/// and returns a single rejection. It does not hide recipient-search timing.
/// Keep subsequent reader errors local, as with all other diagnostic detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Interactive,
    Automated,
}

/// Local diagnostics for the authenticated signer and other participants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub signer: Identity,
    pub status: Sender,
    pub freshness: Option<Status>,
    pub last_verified_sync_time: Option<u64>,
    pub stale: bool,
    pub receiver: Option<(Identity, KeyUse)>,
    pub participants: Vec<Observation>,
}

#[derive(Debug)]
#[must_use = "surface the sender, freshness and retired key status to the local user"]
pub struct Outcome<T> {
    pub report: Report,
    pub value: T,
}

#[derive(Debug)]
pub enum Error {
    Policy(PolicyError),
    UnknownContact(Identity),
    Revoked(Identity),
    Message(actual_trash_messages::Error),
    Rejected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(e) => e.fmt(f),
            Self::UnknownContact(_) => f.write_str("unknown contact"),
            Self::Revoked(_) => f.write_str("authenticated signer revoked"),
            Self::Message(e) => e.fmt(f),
            Self::Rejected => f.write_str("operation rejected"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Policy(e) => Some(e),
            Self::Message(e) => Some(e),
            _ => None,
        }
    }
}

impl From<PolicyError> for Error {
    fn from(e: PolicyError) -> Self {
        Self::Policy(e)
    }
}

impl From<actual_trash_messages::Error> for Error {
    fn from(e: actual_trash_messages::Error) -> Self {
        Self::Message(e)
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Message(e.into())
    }
}

type Result<T> = std::result::Result<T, Error>;

/// A view of a durable profile. Each call verifies the generation is current
/// and samples the clock once. Reopen a stale profile before retrying.
pub struct Messages<'a> {
    client: &'a ClientStore<'a>,
    known: Vec<Identity>,
    mode: Mode,
    clock: fn() -> Option<u64>,
    threshold: u64,
}

impl<'a> Messages<'a> {
    pub fn new(
        client: &'a ClientStore<'a>,
        mode: Mode,
        clock: fn() -> Option<u64>,
        threshold: u64,
    ) -> Self {
        let mut known: Vec<_> = client
            .contacts()
            .values()
            .chain(client.owners().keys())
            .copied()
            .collect();
        known.sort_unstable();
        known.dedup();
        Self {
            client,
            known,
            mode,
            clock,
            threshold,
        }
    }

    fn run<T>(&self, operation: impl FnOnce(Option<u64>) -> Result<T>) -> Result<T> {
        let result = self
            .client
            .check()
            .map_err(Error::from)
            .and_then(|()| operation((self.clock)()));
        match self.mode {
            Mode::Interactive => result,
            Mode::Automated => result.map_err(|_| Error::Rejected),
        }
    }

    fn observation(&self, id: Identity, now: Option<u64>) -> Observation {
        let freshness = self
            .client
            .coverage(id)
            .map(|c| c.freshness)
            .unwrap_or_default();
        Observation {
            id,
            status: freshness.status,
            stale: freshness.stale(now, self.threshold),
        }
    }

    fn report(&self, signer: Identity, now: Option<u64>) -> Report {
        let observation = self.observation(signer, now);
        Report {
            signer,
            status: self.client.resolve_sender(signer),
            freshness: observation.status,
            stale: observation.stale,
            last_verified_sync_time: self
                .client
                .coverage(signer)
                .and_then(|c| c.freshness.observed),
            receiver: None,
            participants: vec![],
        }
    }

    fn accept(&self, signer: Identity, now: Option<u64>) -> Result<Report> {
        let report = self.report(signer, now);
        match report.status {
            Sender::Revoked => Err(Error::Revoked(signer)),
            Sender::Unchecked if self.mode == Mode::Automated => Err(Error::Rejected),
            _ => Ok(report),
        }
    }

    /// Check every requested identity before writing the header.
    pub fn encrypt(
        &self,
        key: &dyn Signer,
        recipients: &[Identity],
        file: impl Read,
        output: impl Write,
    ) -> Result<Outcome<()>> {
        self.run(|now| {
            let key = PinnedSigner::new(key);
            let signer = Identity::from(key.verifying_key());
            self.client.signing_owner(signer, true)?;
            let mut report = self.report(signer, now);
            let mut ids = recipients.to_vec();
            ids.sort_unstable();
            ids.dedup();
            let mut targets = Vec::with_capacity(ids.len());
            for id in ids {
                if self.known.binary_search(&id).is_err() {
                    return Err(Error::UnknownContact(id));
                }
                targets.push((id, self.client.target(id)?));
                if id != signer {
                    report.participants.push(self.observation(id, now));
                }
            }
            actual_trash_messages::encrypt(&key, &targets, file, output)?;
            Ok(Outcome { report, value: () })
        })
    }

    fn receive<T>(
        &self,
        now: Option<u64>,
        selection: Option<&[Identity]>,
        open: impl FnOnce(&[(Identity, &DecapsulationKey1024)], &[Identity]) -> Result<(Identities, T)>,
    ) -> Result<Outcome<T>> {
        let mut senders = selection.unwrap_or(&self.known).to_vec();
        if self.mode == Mode::Automated {
            senders.retain(|&id| self.client.revocation(id).is_none());
        }
        if senders.is_empty() {
            return Err(Error::Rejected);
        }
        let secrets = self.client.receiver_pairs()?;
        if secrets.is_empty() {
            return Err(Error::Rejected);
        }
        let keys: Vec<_> = secrets.iter().map(|(id, dk)| (*id, dk)).collect();
        let (ids, value) = open(&keys, &senders)?;
        let mut report = self.accept(Identity::from(&ids.sender), now)?;
        let (id, ek) = ids.recipient;
        let usage = self.client.owners()[&id]
            .receiver_keys()
            .find_map(|(key, usage)| (key == &ek).then_some(usage))
            .ok_or(Error::Rejected)?;
        report.receiver = Some((id, usage));
        if id != report.signer {
            report.participants.push(self.observation(id, now));
        }
        Ok(Outcome { report, value })
    }

    /// Authenticate the entire message before releasing plaintext. An omitted
    /// sender list selects all known identities. An explicit list is exact.
    /// After authentication and sender approval, `output` receives the report
    /// once. Return a writer to release the plaintext or an error to abort.
    pub fn decrypt<W: Write>(
        &self,
        senders: Option<&[Identity]>,
        input: impl Read,
        output: impl FnOnce(&Report) -> Result<W>,
    ) -> Result<Outcome<()>> {
        self.run(|now| {
            stage(output, |staging| {
                self.receive(now, senders, |keys, ids| {
                    Ok((
                        actual_trash_messages::decrypt(keys, ids, input, staging)?,
                        (),
                    ))
                })
            })
        })
    }

    /// Authenticate without plaintext output. Sender selection follows [Self::decrypt].
    pub fn authenticate(
        &self,
        senders: Option<&[Identity]>,
        input: impl Read,
    ) -> Result<Outcome<u64>> {
        self.run(|now| {
            self.receive(now, senders, |keys, ids| {
                let auth = actual_trash_messages::authenticate(keys, ids, input)?;
                Ok((auth.identities, auth.payload_len))
            })
        })
    }

    /// Check the sender before disclosing length or allowing range selection.
    /// The reader keeps its original authorization through all reads and seeks.
    pub fn decrypt_reader<R: Read + Seek>(
        &self,
        senders: Option<&[Identity]>,
        input: R,
    ) -> Result<Outcome<DecryptReader<R>>> {
        self.run(|now| {
            self.receive(now, senders, |keys, ids| {
                Ok(actual_trash_messages::decrypt_reader(keys, ids, input)?)
            })
        })
    }
}

fn stage<T, W: Write>(
    output: impl FnOnce(&Report) -> Result<W>,
    verify: impl FnOnce(&mut std::fs::File) -> Result<Outcome<T>>,
) -> Result<Outcome<T>> {
    let mut staging = tempfile::tempfile()?;
    let verified = verify(&mut staging)?;
    staging.rewind()?;
    let mut output = output(&verified.report)?;
    io::copy(&mut staging, &mut output)?;
    output.flush()?;
    Ok(verified)
}
