use super::Error;
use crate::{
    Identity, VerifyingKey87,
    checkpoint::{
        self, CheckpointBody, CheckpointBuilder, LogSigningRequest, Signature, WitnessPolicy,
        WitnessedCheckpoint,
    },
    tlog::{Frontier, HashTile, ProofPlan},
    witness::CosignRequest,
};

/// Published and pending checkpoints for one log and witness configuration.
/// Renewals may replace published entries in memory between durable advances.
/// Both use the §6.1 encoding. Only the published record is served to readers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Publication<'a> {
    pub published: Option<&'a [u8]>,
    pub pending: Option<&'a [u8]>,
}

/// Serializes checkpoint rounds independently of event admission. Each
/// persistence callback must atomically compare the expected records with
/// storage and install the new records before returning true. On an uncertain
/// result, reload both records before proceeding.
pub struct Publisher<'key> {
    log: &'key VerifyingKey87,
    policy: WitnessPolicy<'key>,
    published: Option<CheckpointBuilder>,
    pending: Option<CheckpointBuilder>,
}

impl<'key> Publisher<'key> {
    pub fn new(log: &'key VerifyingKey87, policy: WitnessPolicy<'key>) -> Self {
        Self {
            log,
            policy,
            published: None,
            pending: None,
        }
    }

    /// Reverify the log and all saved witness signatures under the original
    /// configuration. The caller supplies trusted durable records from the
    /// same append-only store, which may have advanced beyond either record.
    pub fn restore(
        log: &'key VerifyingKey87,
        policy: WitnessPolicy<'key>,
        saved: Publication<'_>,
    ) -> Result<Self, Error> {
        let resume = |bytes| WitnessedCheckpoint::parse(bytes)?.resume(log, &policy);
        let published = saved.published.map(resume).transpose()?;
        let pending = saved.pending.map(resume).transpose()?;
        if published
            .as_ref()
            .is_some_and(|p| p.witnesses().len() < policy.threshold())
        {
            return Err(Error::InvalidPublication);
        }
        if pending
            .as_ref()
            .is_some_and(|p| p.witnesses().len() >= policy.threshold())
        {
            return Err(Error::InvalidPublication);
        }
        let publisher = Self {
            log,
            policy,
            published,
            pending,
        };
        if let Some(body) = publisher.pending() {
            publisher.check_growth(body)?;
        }
        Ok(publisher)
    }

    pub fn snapshot(&self) -> Publication<'_> {
        Publication {
            published: self.published.as_ref().map(CheckpointBuilder::as_bytes),
            pending: self.pending.as_ref().map(CheckpointBuilder::as_bytes),
        }
    }

    pub fn published(&self) -> Option<CheckpointBody> {
        self.published.as_ref().map(|p| p.signed().body())
    }

    pub fn pending(&self) -> Option<CheckpointBody> {
        self.pending.as_ref().map(|p| p.signed().body())
    }

    fn check_growth(&self, body: CheckpointBody) -> Result<(), Error> {
        if let Some(published) = &self.published {
            let previous = published.signed().body();
            body.check_successor(&previous)?;
            if body == previous {
                return Err(Error::NoGrowth);
            }
        }
        Ok(())
    }

    /// Freeze the latest committed frontier for the external log signer.
    /// A partially witnessed body must be completed before signing another.
    pub fn begin(&mut self, frontier: &Frontier) -> Result<Signing<'_, 'key>, Error> {
        if self.pending.is_some() {
            return Err(Error::RoundInProgress);
        }
        let body = CheckpointBody::from_frontier(self.log, frontier);
        self.check_growth(body)?;
        let request = body.signing_request(self.log)?;
        Ok(Signing {
            publisher: self,
            request,
        })
    }

    /// Remaining configured witnesses, including after a restart.
    pub fn outstanding(&self) -> impl Iterator<Item = Identity> + '_ {
        self.policy.trusted().keys().copied().filter(|id| {
            self.pending
                .as_ref()
                .is_some_and(|p| !p.witnesses().contains(id))
        })
    }

    /// The first request is identical for all [Self::outstanding] witnesses.
    /// Only a retry needs the individual witness's previous tree size.
    pub fn initial_request(&self) -> Result<Vec<u8>, Error> {
        let pending = self.pending.as_ref().ok_or(Error::NoPendingRound)?;
        Ok(CosignRequest::new(0, &[], pending.signed())?.encode())
    }

    fn target(&self, id: Identity) -> Result<(&CheckpointBuilder, &VerifyingKey87), Error> {
        let pending = self.pending.as_ref().ok_or(Error::NoPendingRound)?;
        let key = self
            .policy
            .trusted()
            .get(&id)
            .ok_or(Error::UnknownWitness)?;
        if pending.witnesses().contains(&id) {
            return Err(checkpoint::Error::DuplicateWitness.into());
        }
        Ok((pending, key))
    }

    /// Construct a POST /cosign body. Start with None. Retry only for a
    /// binary 409 response, supplying its entire body. Use the exact tile
    /// widths requested by [ProofPlan], even if the log has since grown.
    /// The caller schedules and bounds retries.
    pub fn request<'a>(
        &self,
        id: Identity,
        stale: Option<&[u8]>,
        lookup: impl FnMut(HashTile) -> Option<&'a [u8]>,
    ) -> Result<Vec<u8>, Error> {
        let signed = self.target(id)?.0.signed();
        let old = match stale {
            None => 0,
            Some(bytes) => {
                u64::from_be_bytes(bytes.try_into().map_err(|_| checkpoint::Error::Malformed)?)
            }
        };
        let proof = ProofPlan::new(old, signed.body().tree_size())?.build(lookup)?;
        Ok(CosignRequest::new(old, &proof, signed)?.encode())
    }

    /// Reuse the published log signature. Most witnesses need an empty
    /// proof at this size. Only a 409 needs a historical proof.
    pub fn renewal_request<'a>(
        &self,
        stale: Option<[u8; 8]>,
        lookup: impl FnMut(HashTile) -> Option<&'a [u8]>,
    ) -> Result<Vec<u8>, Error> {
        if self.pending.is_some() {
            return Err(Error::RoundInProgress);
        }
        let signed = self
            .published
            .as_ref()
            .ok_or(Error::NoPendingRound)?
            .signed();
        let size = signed.body().tree_size();
        let old = stale.map_or(size, u64::from_be_bytes);
        let proof = ProofPlan::new(old, size)?.build(lookup)?;
        Ok(CosignRequest::new(old, &proof, signed)?.encode())
    }

    /// Update the replaceable representation only. The caller serializes
    /// publication and discards replies from superseded rounds.
    pub fn renew(&mut self, id: Identity, reply: &[u8]) -> Result<bool, Error> {
        if self.pending.is_some() {
            return Err(Error::RoundInProgress);
        }
        let key = self
            .policy
            .trusted()
            .get(&id)
            .ok_or(Error::UnknownWitness)?;
        let published = self.published.as_mut().ok_or(Error::NoPendingRound)?;
        Ok(published.renew(key, reply)?)
    }

    /// Verify a 200 response against the requested witness and the pending
    /// body. Persist the reply, atomically publishing on quorum. Returns true
    /// if this reply completed the round.
    pub fn accept(
        &mut self,
        id: Identity,
        signature: &[u8],
        persist: impl FnOnce(Publication<'_>, Publication<'_>) -> bool,
    ) -> Result<bool, Error> {
        let (pending, key) = self.target(id)?;
        let mut next = pending.clone();
        next.add(key, signature)?;
        self.save(next, persist)
    }

    fn save(
        &mut self,
        next: CheckpointBuilder,
        persist: impl FnOnce(Publication<'_>, Publication<'_>) -> bool,
    ) -> Result<bool, Error> {
        let before = self.snapshot();
        let publish = next.witnesses().len() >= self.policy.threshold();
        let after = if publish {
            Publication {
                published: Some(next.as_bytes()),
                pending: None,
            }
        } else {
            Publication {
                pending: Some(next.as_bytes()),
                ..before
            }
        };
        if !persist(before, after) {
            return Err(Error::CommitFailed);
        }
        if publish {
            self.published = Some(next);
            self.pending = None;
        } else {
            self.pending = Some(next);
        }
        Ok(publish)
    }
}

/// A fixed checkpoint body ready for an external hedged ML-DSA-87 signer.
#[must_use]
pub struct Signing<'a, 'key> {
    publisher: &'a mut Publisher<'key>,
    request: LogSigningRequest<'key>,
}

impl Signing<'_, '_> {
    pub fn message(&self) -> &[u8] {
        self.request.message()
    }

    pub fn context(&self) -> &'static [u8] {
        self.request.context()
    }

    /// Verify and persist before any cosign requests can be produced.
    /// Returns true for immediate publication when witnesses are disabled.
    pub fn commit(
        self,
        signature: &Signature,
        persist: impl FnOnce(Publication<'_>, Publication<'_>) -> bool,
    ) -> Result<bool, Error> {
        let signed = self.request.finish(signature)?;
        self.publisher.save(CheckpointBuilder::new(signed), persist)
    }
}
