use std::collections::{BTreeMap, BTreeSet};

use super::{Client, Error, Freshness, Ingestion, Reason, Snapshot};
use crate::{
    Identity, VerifyingKey87,
    checkpoint::{self, CheckpointBody, CheckpointBuilder, WitnessPolicy, WitnessedCheckpoint},
    tlog::{HashTile, ProofPlan, verify_consistency},
    witness::WitnessCheckpoint,
};

/// Only the transport can attest that a response came from a fresh,
/// uncached end-to-end connection to this particular witness origin.
pub enum Reply<'a> {
    Direct(&'a [u8]),
    Cached,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessWarning {
    Unavailable,
    Cached,
    Invalid(checkpoint::Error),
}

pub(super) struct Candidate {
    pub body: CheckpointBody,
    pub bytes: Vec<u8>,
}

impl Candidate {
    fn verify(
        bytes: &[u8],
        log: &VerifyingKey87,
        policy: &WitnessPolicy<'_>,
        old: &Snapshot,
    ) -> Result<Self, Error> {
        let previous = old
            .checkpoint
            .as_ref()
            .map(|_| CheckpointBody::from_frontier(log, &old.frontier));
        let verified = WitnessedCheckpoint::parse(bytes)?.verify(log, policy, previous.as_ref())?;
        Ok(Self {
            body: verified.body(),
            bytes: bytes.to_vec(),
        })
    }
}

/// Collect at most one response per configured witness. Missing responses
/// are treated as unavailable. A failed check consumes the round.
pub struct CrossCheck<'a> {
    state: &'a mut Snapshot,
    log: &'a VerifyingKey87,
    policy: &'a WitnessPolicy<'a>,
    original: Candidate,
    bodies: BTreeMap<u64, CheckpointBody>,
    groups: BTreeMap<u64, (usize, CheckpointBuilder)>,
    warnings: BTreeMap<Identity, WitnessWarning>,
}

impl Client<'_> {
    /// Authenticate the initial log response against the last committed prefix.
    pub fn begin(&mut self, bytes: &[u8]) -> Result<CrossCheck<'_>, Error> {
        let original = Candidate::verify(bytes, self.log, &self.policy, &self.state)?;
        let bodies = BTreeMap::from([(original.body.tree_size(), original.body)]);
        let mut warnings = BTreeMap::new();
        if self.policy.threshold() > 0 {
            for &id in self.policy.trusted().keys() {
                warnings.insert(id, WitnessWarning::Unavailable);
            }
        }
        Ok(CrossCheck {
            state: &mut self.state,
            log: self.log,
            policy: &self.policy,
            original,
            bodies,
            groups: BTreeMap::new(),
            warnings,
        })
    }
}

impl<'a> CrossCheck<'a> {
    /// Query these pinned witnesses directly. Empty for a zero threshold.
    pub fn witnesses(&self) -> impl Iterator<Item = Identity> + '_ {
        self.warnings.keys().copied()
    }

    /// Diagnostic for a witness after [Self::observe]. An unqueried witness
    /// counts as unavailable until its reply is processed.
    pub fn warning(&self, id: Identity) -> Option<WitnessWarning> {
        self.warnings.get(&id).copied()
    }

    fn record(&mut self, body: CheckpointBody) -> Result<(), Error> {
        if let Some(previous) = self.bodies.insert(body.tree_size(), body)
            && previous != body
        {
            return Err(checkpoint::Error::Equivocation.into());
        }
        Ok(())
    }

    /// Replies from unknown witnesses or from an already counted witness
    /// do not count toward the response threshold.
    pub fn observe(mut self, id: Identity, reply: Reply<'_>) -> Result<Self, Error> {
        if !self.warnings.contains_key(&id) {
            return Ok(self);
        }
        let key = self.policy.trusted()[&id];
        let result = match reply {
            Reply::Unavailable => Err(WitnessWarning::Unavailable),
            Reply::Cached => Err(WitnessWarning::Cached),
            Reply::Direct(bytes) => {
                WitnessCheckpoint::verify(bytes, self.log, key).map_err(WitnessWarning::Invalid)
            }
        };
        match result {
            Err(warning) => {
                self.warnings.insert(id, warning);
            }
            Ok(response) => {
                self.warnings.remove(&id);
                let signed = response.signed();
                self.record(signed.body())?;
                let size = signed.body().tree_size();
                if size > self.original.body.tree_size() {
                    let (count, builder) = self
                        .groups
                        .entry(size)
                        .or_insert_with(|| (0, CheckpointBuilder::new(signed)));
                    if *count < self.policy.threshold() {
                        builder.add(key, response.signature())?;
                        *count += 1;
                    }
                }
            }
        }
        Ok(self)
    }

    /// A newer signed witness response requires an uncached log retry.
    pub fn needs_retry(&self) -> bool {
        !self.groups.is_empty()
    }

    /// Supply the uncached log retry when [Self::needs_retry] is true.
    /// Pass None if it could not be retrieved or no retry was needed.
    pub fn checks(mut self, retry: Option<&[u8]>) -> Result<Checks<'a>, Error> {
        let mut newer = None;
        if let Some(bytes) = retry {
            let candidate = Candidate::verify(bytes, self.log, self.policy, self.state)?;
            self.record(candidate.body)?;
            if candidate.body.tree_size() > self.original.body.tree_size() {
                newer = Some(candidate);
            }
        }
        let size = newer.as_ref().unwrap_or(&self.original).body.tree_size();
        let assembled = self
            .groups
            .into_iter()
            .rev()
            .find(|(n, (count, _))| *n > size && *count >= self.policy.threshold());
        let (target, fallback) = if let Some((_, (_, builder))) = assembled {
            (
                Candidate::verify(builder.as_bytes(), self.log, self.policy, self.state)?,
                Some(self.original),
            )
        } else {
            (newer.unwrap_or(self.original), None)
        };
        let status = if self.policy.threshold() == 0 {
            Freshness::NotFresh(Reason::NoWitnesses)
        } else if self.bodies.keys().any(|&n| n > target.body.tree_size()) {
            Freshness::NotFresh(Reason::WitnessLag)
        } else if self.policy.trusted().len() - self.warnings.len()
            < self.policy.required_responses()
        {
            Freshness::NotFresh(Reason::WitnessShortfall)
        } else {
            Freshness::Verified
        };
        Ok(Checks {
            state: self.state,
            bodies: self.bodies.into_values().collect(),
            target,
            fallback,
            status,
            warnings: self.warnings,
        })
    }
}

/// Cross-check every distinct pair of signed bodies, retaining the original
/// log checkpoint even if a retry or a witness quorum advanced the target.
pub struct Checks<'a> {
    state: &'a mut Snapshot,
    bodies: Vec<CheckpointBody>,
    target: Candidate,
    fallback: Option<Candidate>,
    status: Freshness,
    warnings: BTreeMap<Identity, WitnessWarning>,
}

impl<'a> Checks<'a> {
    fn pairs(&self) -> impl Iterator<Item = (&CheckpointBody, &CheckpointBody, ProofPlan)> {
        self.bodies
            .iter()
            .enumerate()
            .filter(|(_, a)| a.tree_size() != 0)
            .flat_map(|(i, a)| {
                self.bodies[i + 1..]
                    .iter()
                    .map(move |b| (a, b, ProofPlan::new(a.tree_size(), b.tree_size()).unwrap()))
            })
    }

    /// Fetch each requested tile at its exact historical width.
    pub fn hash_tiles(&self) -> BTreeSet<HashTile> {
        let mut tiles = BTreeSet::new();
        for (_, _, plan) in self.pairs() {
            tiles.extend(plan.tiles());
        }
        tiles
    }

    /// Return None from the lookup only for unavailable tiles. Missing proofs
    /// beyond the log's published size can indicate lag. Incorrect proofs and
    /// malformed responses always abort, including above the selected target.
    pub fn verify<'b>(
        mut self,
        mut lookup: impl FnMut(HashTile) -> Option<&'b [u8]>,
    ) -> Result<Ingestion<'a>, Error> {
        let mut lag = false;
        for (a, b, plan) in self.pairs() {
            let mut missing = false;
            let result = plan.build(|tile| {
                let bytes = lookup(tile);
                missing = bytes.is_none();
                bytes
            });
            if missing {
                if b.tree_size() > self.target.body.tree_size() {
                    continue;
                }
                if self
                    .fallback
                    .as_ref()
                    .is_some_and(|cp| b.tree_size() > cp.body.tree_size())
                {
                    lag = true;
                    continue;
                }
                return Err(Error::Unavailable);
            }
            verify_consistency(a.tree_size(), b.tree_size(), a.root(), b.root(), &result?)?;
        }
        if lag {
            self.target = self.fallback.take().unwrap();
            self.status = Freshness::NotFresh(Reason::WitnessLag);
        }
        Ok(Ingestion::new(
            self.state,
            self.target,
            self.fallback,
            self.status,
            self.warnings,
        ))
    }
}
