//! Offline Messages operations against one immutable Keys snapshot (KEYS.md §8.3).
//!
//! Pass the locally pinned contacts and all retained receiver keys to [Messages].
//! Refresh the [Client] separately, independently of incoming messages. Surface
//! [Report] to the local user, especially unchecked status, stale or missing
//! witness evidence and use of retired keys. Errors and reports are local.
//! Enable the optional `sync` feature for explicit HTTPS freshening and
//! event submission through `actual_trash_client::sync::Network`.
//! The independent `store` feature provides durable SQLite client state,
//! including **plaintext** private keys and contacts. See the store module
//! for storage precautions.
//!
//! Whole-file output is staged in anonymous temporary files. Choose a trusted
//! temporary directory with enough room for the plaintext. Dropping a file
//! discards it but does not guarantee secure erasure. Streamed and ranged
//! operations can release a verified prefix before a later I/O or data error.
//!
//! ```
//! use actual_trash_messages::{Identity, SigningKey87};
//! use actual_trash_keys::{checkpoint::WitnessPolicy, client::{Client, Sender}};
//! use actual_trash_client::{Messages, Mode, Signers};
//!
//! // Disposable test keys and a local signing-only identity before first sync.
//! let log = SigningKey87::from_seed(&[1; 32]).unwrap();
//! let key = SigningKey87::from_seed(&[2; 32]).unwrap();
//! let mut client = Client::new(log.verifying_key(), WitnessPolicy::new([], 0, 0)?);
//! client.register_own(Identity::from(key.verifying_key()), None);
//! let messages = Messages::new(&client, [], [], Mode::Interactive, 100, 30);
//! let file = b"release notes".as_slice();
//! let signed = messages.sign(&key, file)?;
//! let verified = messages.verify(Signers::Known, file, signed.value.as_slice())?;
//! assert_eq!(verified.value, file.len() as u64);
//! assert_eq!(verified.report.status, Sender::Unchecked);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
#![forbid(unsafe_code)]

mod signatures;
#[cfg(feature = "store")]
pub mod store;
#[cfg(feature = "sync")]
pub mod sync;

use actual_trash_keys::client::{Client, Error as PolicyError, Freshness, OwnIdentity, Sender};
use actual_trash_messages::{
    DecapsulationKey1024, DecryptReader, EncapsulationKey1024, Identities, Identity, PinnedSigner,
    Signer,
};
pub use signatures::Signers;
use std::{
    fmt,
    io::{self, Read, Seek, Write},
};

/// Interactive use permits unchecked senders with an explicit status.
/// Automated use excludes revoked message senders, withholds unchecked input
/// and returns a single rejection. It does not hide recipient-search timing.
/// Keep subsequent reader errors local, as with all other diagnostic detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Interactive,
    Automated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUse {
    Active,
    Pending,
    Retired,
}

impl KeyUse {
    fn classify(own: &OwnIdentity, ek: &EncapsulationKey1024) -> Self {
        if own.active.as_deref() == Some(ek) {
            Self::Active
        } else if own.pending.as_ref().and_then(|p| p.ek.as_deref()) == Some(ek) {
            Self::Pending
        } else {
            Self::Retired
        }
    }
}

/// Local diagnostics for the authenticated signer and, on decryption, receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub signer: Identity,
    pub status: Sender,
    pub freshness: Option<Freshness>,
    pub last_verified_sync_time: Option<u64>,
    pub stale: bool,
    pub receiver: Option<(Identity, KeyUse)>,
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

/// A local view of the client's own identities, contacts and key material.
pub struct Messages<'a> {
    client: &'a Client<'a>,
    known: Vec<Identity>,
    receivers: Vec<(Identity, &'a DecapsulationKey1024)>,
    mode: Mode,
    stale: bool,
}

impl<'a> Messages<'a> {
    /// Include active, pending and retained receiver keys. Only pairs belonging
    /// to locally registered identities are used. Supply time and threshold in
    /// the same units used when committing a sync. Recreate this view when
    /// evaluating freshness at a different time.
    pub fn new(
        client: &'a Client<'a>,
        contacts: impl IntoIterator<Item = Identity>,
        receivers: impl IntoIterator<Item = (Identity, &'a DecapsulationKey1024)>,
        mode: Mode,
        now: u64,
        threshold: u64,
    ) -> Self {
        let snapshot = client.snapshot();
        let mut known: Vec<_> = contacts
            .into_iter()
            .chain(snapshot.own.keys().copied())
            .collect();
        known.sort_unstable();
        known.dedup();
        let receivers = receivers
            .into_iter()
            .filter(|(id, _)| snapshot.own.contains_key(id))
            .collect();
        Self {
            client,
            known,
            receivers,
            mode,
            stale: snapshot.is_stale(now, threshold),
        }
    }

    fn run<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        match self.mode {
            Mode::Interactive => operation(),
            Mode::Automated => operation().map_err(|_| Error::Rejected),
        }
    }

    fn report(&self, signer: Identity) -> Report {
        let snapshot = self.client.snapshot();
        Report {
            signer,
            status: self.client.resolve_sender(signer),
            freshness: snapshot.freshness,
            last_verified_sync_time: snapshot.last_verified_sync_time,
            stale: self.stale,
            receiver: None,
        }
    }

    fn accept(&self, signer: Identity) -> Result<Report> {
        let report = self.report(signer);
        match report.status {
            Sender::Revoked => Err(Error::Revoked(signer)),
            Sender::Unchecked if self.mode == Mode::Automated => Err(Error::Rejected),
            _ => Ok(report),
        }
    }

    /// Resolve pinned recipients, including explicit self-delivery, before
    /// reading the file or writing any ciphertext.
    pub fn encrypt(
        &self,
        key: &dyn Signer,
        recipients: &[Identity],
        file: impl Read,
        output: impl Write,
    ) -> Result<Outcome<()>> {
        self.run(|| {
            let key = PinnedSigner::new(key);
            let signer = Identity::from(key.verifying_key());
            for &id in recipients {
                if self.known.binary_search(&id).is_err() {
                    return Err(Error::UnknownContact(id));
                }
            }
            let targets = self
                .client
                .recipients(signer, recipients.iter().copied(), |ek| {
                    self.receivers
                        .iter()
                        .any(|&(id, dk)| id == signer && dk.encapsulation_key() == ek)
                })?;
            actual_trash_messages::encrypt(&key, &targets, file, output)?;
            Ok(Outcome {
                report: self.report(signer),
                value: (),
            })
        })
    }

    fn senders(&self) -> Vec<Identity> {
        self.known
            .iter()
            .copied()
            .filter(|&id| self.mode == Mode::Interactive || !self.client.is_revoked(id))
            .collect()
    }

    fn received(&self, ids: Identities) -> Result<Report> {
        let mut report = self.accept(Identity::from(&ids.sender))?;
        let (id, ek) = ids.recipient;
        let own = &self.client.snapshot().own[&id];
        report.receiver = Some((id, KeyUse::classify(own, &ek)));
        Ok(report)
    }

    /// Release plaintext only after authenticating the entire message and
    /// checking the authenticated sender against the cached state.
    pub fn decrypt(&self, input: impl Read, output: impl Write) -> Result<Outcome<()>> {
        self.run(|| {
            stage(output, |staging| {
                let ids = actual_trash_messages::decrypt(
                    &self.receivers,
                    &self.senders(),
                    input,
                    staging,
                )?;
                Ok(Outcome {
                    report: self.received(ids)?,
                    value: (),
                })
            })
        })
    }

    /// Authenticate without decrypting. Return the authenticated payload length.
    pub fn authenticate(&self, input: impl Read) -> Result<Outcome<u64>> {
        self.run(|| {
            let auth =
                actual_trash_messages::authenticate(&self.receivers, &self.senders(), input)?;
            Ok(Outcome {
                report: self.received(auth.identities)?,
                value: auth.payload_len,
            })
        })
    }

    /// Check the header, trailer, framing and sender before exposing length
    /// or allowing range selection. The reader authenticates chunks on demand.
    pub fn decrypt_reader<R: Read + Seek>(&self, input: R) -> Result<Outcome<DecryptReader<R>>> {
        self.run(|| {
            let (ids, reader) =
                actual_trash_messages::decrypt_reader(&self.receivers, &self.senders(), input)?;
            Ok(Outcome {
                report: self.received(ids)?,
                value: reader,
            })
        })
    }
}

fn stage<T>(
    mut output: impl Write,
    verify: impl FnOnce(&mut std::fs::File) -> Result<T>,
) -> Result<T> {
    let mut staging = tempfile::tempfile()?;
    let verified = verify(&mut staging)?;
    staging.rewind()?;
    io::copy(&mut staging, &mut output)?;
    output.flush()?;
    Ok(verified)
}
