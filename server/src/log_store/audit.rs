//! Strict audit and startup share one replay from genesis. Only a writer can
//! repair framing at EOF. Neither path signs or contacts the witnesses.
use super::{CHECKPOINT, COSIGNATURE, EVENT, Index, binding, journal};
use crate::{Error, Result, admission::CHARGE_SIZE};
use actual_trash_keys::{
    Identity, State, VerifyingKey87,
    checkpoint::{CheckpointBody, WitnessPolicy, WitnessedCheckpoint},
    log::{Publisher, Submission},
    tlog::{Frontier, Hash, HashTile},
};
use std::{collections::BTreeMap, path::Path};

/// The full committed head may extend beyond both publication records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub size: u64,
    pub root: Hash,
    pub active: usize,
    pub revoked: usize,
    pub published: Option<u64>,
    pub pending: Option<u64>,
    pub retained: Option<u64>,
}

/// Incremental replay of the log journal from genesis.
pub struct Replay<'a> {
    index: Index,
    signed: Frontier,
    publisher: Publisher<'a>,
    retained: Option<CheckpointBody>,
}

impl<'a> Replay<'a> {
    pub fn new(
        log: &'a VerifyingKey87,
        policy: WitnessPolicy<'a>,
        retained: Option<&[u8]>,
    ) -> Result<Self> {
        policy.check_log(log).map_err(|_| Error::Configuration)?;
        let retained = retained
            .map(|bytes| {
                WitnessedCheckpoint::parse(bytes)?
                    .verify(log, &policy, None)
                    .map(|c| c.body())
            })
            .transpose()
            .map_err(|e| Error::Audit(format!("retained checkpoint ({e})")))?;
        Ok(Self {
            index: Index::default(),
            signed: Frontier::default(),
            publisher: Publisher::new(log, policy),
            retained,
        })
    }

    /// Validate a charge and framed event at its journal record offset.
    /// Failed admissions leave the previous verified prefix intact.
    pub fn push_event(&mut self, at: u64, payload: &[u8]) -> Result<Vec<(HashTile, Hash)>> {
        self.admit(at, payload).map_err(|e| match e {
            Error::Audit(_) => e,
            _ => Error::Audit(format!("event {} ({e})", self.size())),
        })
    }

    fn admit(&mut self, at: u64, payload: &[u8]) -> Result<Vec<(HashTile, Hash)>> {
        let index = &mut self.index;
        let (charge, frame) = payload
            .split_first_chunk::<CHARGE_SIZE>()
            .ok_or(Error::Corrupt)?;
        let (len, raw) = frame.split_first_chunk().ok_or(Error::Corrupt)?;
        if u32::from_be_bytes(*len) as usize != raw.len() {
            return Err(Error::Corrupt);
        }
        let event = Submission::prepare(raw, |id| index.identities.get(&id))?;
        index.admit(event, at, |quota, class, append| {
            quota.validate(charge, class)?;
            if let Some(cp) = self.retained
                && cp.tree_size() == append.frontier.size()
                && *cp.root() != append.frontier.root()
            {
                return Err(Error::Audit(format!(
                    "retained checkpoint root mismatch at size {}",
                    cp.tree_size()
                )));
            }
            Ok(*charge)
        })
    }

    pub fn identities(&self) -> &BTreeMap<Identity, State> {
        &self.index.identities
    }

    pub fn size(&self) -> u64 {
        self.index.head.size()
    }

    pub(super) fn push(&mut self, at: u64, tag: u8, payload: &[u8]) -> Result<()> {
        match tag {
            EVENT => {
                self.push_event(at, payload)?;
            }
            CHECKPOINT => {
                let index = &self.index;
                let (body, sig) = payload.split_last_chunk().ok_or(Error::Corrupt)?;
                // Admissions can finish while the log signs a frozen prefix.
                // Advance between signed sizes so each leaf is reused at most once.
                let size = CheckpointBody::parse(body)?.tree_size();
                if size == index.head.size() {
                    self.signed.clone_from(&index.head);
                } else {
                    let end = usize::try_from(size).map_err(|_| Error::Corrupt)?;
                    let leaves = index.hashes[0]
                        .get(self.signed.size() as usize..end)
                        .ok_or(Error::Corrupt)?;
                    for &leaf in leaves {
                        self.signed.append(leaf).map_err(|_| Error::Corrupt)?;
                    }
                }
                let request = self.publisher.begin(&self.signed)?;
                if body != request.message() {
                    return Err(Error::Corrupt);
                }
                request.commit(sig, |_, _| true)?;
            }
            COSIGNATURE => {
                let (id, sig) = payload.split_first_chunk().ok_or(Error::Corrupt)?;
                self.publisher
                    .accept(Identity::from_bytes(*id), sig, |_, _| true)?;
            }
            _ => return Err(Error::Corrupt),
        }
        Ok(())
    }

    pub(super) fn finish(mut self) -> Index {
        self.index.save(self.publisher.snapshot());
        self.index
    }

    pub fn report(self) -> Result<Report> {
        let published = self.publisher.published().map(|cp| cp.tree_size());
        let pending = self.publisher.pending().map(|cp| cp.tree_size());
        let retained = self.retained.map(|cp| cp.tree_size());
        if let Some(size) = retained
            && published.is_none_or(|n| n < size)
        {
            let actual = published.map_or_else(
                || "missing published checkpoint".to_owned(),
                |n| format!("published size {n}"),
            );
            return Err(Error::Audit(format!(
                "publication rollback, retained size {size}, {actual}"
            )));
        }
        let revoked = self
            .index
            .identities
            .values()
            .filter(|v| matches!(v, State::Revoked))
            .count();
        Ok(Report {
            size: self.index.head.size(),
            root: self.index.head.root(),
            active: self.index.identities.len() - revoked,
            revoked,
            published,
            pending,
            retained,
        })
    }
}

/// Verify a read-only snapshot, optionally anchored by an independent /checkpoint.
pub fn audit_log(
    path: impl AsRef<Path>,
    log: &VerifyingKey87,
    policy: WitnessPolicy<'_>,
    retained: Option<&[u8]>,
) -> Result<Report> {
    let expected = binding(log, &policy);
    let mut replay = Replay::new(log, policy, retained)?;
    journal::audit(path.as_ref(), &expected, |at, tag, bytes| {
        replay.push(at, tag, bytes)
    })?;
    replay.report()
}
