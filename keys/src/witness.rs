//! Blind witness protocol (KEYS.md §§6.2, 7.4).
//!
//! Parse and verify the request against a configured log before taking the
//! per-log lock. Hold that lock from reading durable state through persisting
//! the signed response. Both commit callbacks must compare the expected state
//! inside the durable transaction and return true only after successful commit.
//! On an uncertain outcome reload state before processing another request.

pub use crate::checkpoint::Error;
use crate::{
    Identity, VerifyingKey87,
    checkpoint::{
        CheckpointBody, CosignResponse, SIGNED_SIZE, Signature, SignedCheckpoint, WITNESS_CONTEXT,
        WITNESS_RENEWAL,
    },
    tlog::{Frontier, Hash, MAX_CONSISTENCY_PROOF, verify_consistency},
};

const REQUEST_HEADER: usize = 9;
/// Durable body, log signature and timestamped witness reply (§6.2).
pub const LAST_SIGNED_SIZE: usize = SIGNED_SIZE + CosignResponse::SIZE;

/// A framed POST body. The requested starting size and proof are unsigned.
#[derive(Debug)]
pub struct CosignRequest<'a> {
    old_size: u64,
    proof: &'a [Hash],
    body: CheckpointBody,
    signature: &'a Signature,
}

impl<'a> CosignRequest<'a> {
    pub fn new(
        old_size: u64,
        proof: &'a [Hash],
        signed: SignedCheckpoint<'a>,
    ) -> Result<Self, Error> {
        Self {
            old_size,
            proof,
            body: signed.body,
            signature: signed.signature,
        }
        .validate()
    }

    fn validate(self) -> Result<Self, Error> {
        let new = self.body.tree_size();
        if self.proof.len() > MAX_CONSISTENCY_PROOF
            || self.old_size > new
            || ((self.old_size == 0 || self.old_size == new) && !self.proof.is_empty())
        {
            return Err(Error::Malformed);
        }
        Ok(self)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(REQUEST_HEADER + self.proof.len() * 64 + SIGNED_SIZE);
        bytes.extend_from_slice(&self.old_size.to_be_bytes());
        bytes.push(self.proof.len() as u8);
        bytes.extend_from_slice(self.proof.as_flattened());
        bytes.extend_from_slice(self.body.as_bytes());
        bytes.extend_from_slice(self.signature);
        bytes
    }

    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let header = bytes.get(..REQUEST_HEADER).ok_or(Error::Malformed)?;
        let count = usize::from(header[8]);
        let end = REQUEST_HEADER + count * 64;
        if count > MAX_CONSISTENCY_PROOF || bytes.len() != end + SIGNED_SIZE {
            return Err(Error::Malformed);
        }
        Self {
            old_size: u64::from_be_bytes(*header.first_chunk().unwrap()),
            proof: bytes[REQUEST_HEADER..end].as_chunks::<64>().0,
            body: CheckpointBody::parse(&bytes[end..end + CheckpointBody::SIZE])?,
            signature: bytes.last_chunk().unwrap(),
        }
        .validate()
    }

    /// Look up the pinned log key by this ID. Unknown logs have no state.
    pub fn log_id(&self) -> Identity {
        self.body.log_id()
    }

    pub fn verify(self, log: &VerifyingKey87) -> Result<VerifiedRequest<'a>, Error> {
        let signed = self.body.signing_request(log)?.finish(self.signature)?;
        Ok(VerifiedRequest {
            old_size: self.old_size,
            proof: self.proof,
            signed,
        })
    }
}

/// A verified log signature. Proof checking needs the durable old body.
pub struct VerifiedRequest<'a> {
    old_size: u64,
    proof: &'a [Hash],
    signed: SignedCheckpoint<'a>,
}

impl<'a> VerifiedRequest<'a> {
    /// Log-authenticated checkpoint to preserve with an unsigned advance.
    pub fn signed(&self) -> SignedCheckpoint<'a> {
        self.signed
    }
}

/// One configured log. The signed response may lag the durable body after
/// a crash or a signer failure. Keep the two records separate.
pub struct WitnessState {
    witness: Box<VerifyingKey87>,
    last: CheckpointBody,
    last_signed: Option<Box<[u8; LAST_SIGNED_SIZE]>>,
}

impl WitnessState {
    pub fn genesis(log: &VerifyingKey87, witness: &VerifyingKey87) -> Self {
        Self {
            witness: Box::new(witness.clone()),
            last: CheckpointBody::from_frontier(log, &Frontier::default()),
            last_signed: None,
        }
    }

    /// Restore the durable body and verify any cached signatures.
    pub fn restore(
        log: &VerifyingKey87,
        witness: &VerifyingKey87,
        last: CheckpointBody,
        last_signed: Option<&[u8]>,
    ) -> Result<Self, Error> {
        if last.log_id() != Identity::from(log) {
            return Err(Error::WrongLog);
        }
        let last_signed = if let Some(bytes) = last_signed {
            let bytes: &[u8; LAST_SIGNED_SIZE] = bytes.try_into().map_err(|_| Error::Malformed)?;
            let body = CheckpointBody::parse(&bytes[..CheckpointBody::SIZE])?;
            last.check_successor(&body)?;
            body.signing_request(log)?
                .finish(bytes[CheckpointBody::SIZE..SIGNED_SIZE].try_into().unwrap())?;
            CosignResponse::parse(&bytes[SIGNED_SIZE..])?.verify(witness, &body)?;
            Some(Box::new(*bytes))
        } else {
            None
        };
        Ok(Self {
            witness: Box::new(witness.clone()),
            last,
            last_signed,
        })
    }

    pub fn last_body(&self) -> CheckpointBody {
        self.last
    }

    /// Last durable signing record, possibly from an earlier body.
    pub fn last_signed(&self) -> Option<&[u8; LAST_SIGNED_SIZE]> {
        self.last_signed.as_deref()
    }

    fn last_response(&self) -> Option<CosignResponse<'_>> {
        let record = self.last_signed()?;
        Some(CosignResponse::parse(&record[SIGNED_SIZE..]).unwrap())
    }

    pub fn last_timestamp(&self) -> Option<u64> {
        self.last_response().map(|reply| reply.timestamp())
    }

    fn reuse_response(&self, timestamp: u64) -> Result<bool, Error> {
        let Some(last) = self.last_timestamp() else {
            return Ok(false);
        };
        // Check the clock even if the durable head has already advanced.
        let age = timestamp.checked_sub(last).ok_or(Error::ClockError)?;
        Ok(age < WITNESS_RENEWAL
            && self
                .last_signed()
                .is_some_and(|record| record.starts_with(self.last.as_bytes())))
    }

    /// Evaluate a verified request against the locked, current state. An
    /// invalid proof is distinct from signed evidence of equivocation.
    pub fn plan<'a>(&'a mut self, request: VerifiedRequest<'a>) -> Result<Decision<'a>, Error> {
        let new = request.signed.body;
        new.check_successor(&self.last)?;
        let old = self.last.tree_size();
        if request.old_size != old {
            return Err(Error::Stale(old));
        }
        if new.tree_size() == old {
            return Ok(Decision::Current(Committed {
                state: self,
                log_sig: request.signed.signature,
            }));
        }
        verify_consistency(
            old,
            new.tree_size(),
            self.last.root(),
            new.root(),
            request.proof,
        )
        .map_err(|_| Error::InvalidProof)?;
        Ok(Decision::Advance(Advance {
            state: self,
            signed: request.signed,
        }))
    }
}

/// The requested body is already durable or requires an advance.
pub enum Decision<'a> {
    Current(Committed<'a>),
    Advance(Advance<'a>),
}

/// A proposed durable advance. No signing request is available until commit.
#[must_use]
pub struct Advance<'a> {
    state: &'a mut WitnessState,
    signed: SignedCheckpoint<'a>,
}

impl<'a> Advance<'a> {
    /// Compare and replace the old durable body, preserving `last_signed`.
    pub fn commit(
        self,
        replace: impl FnOnce(&CheckpointBody, &CheckpointBody) -> bool,
    ) -> Result<Committed<'a>, Error> {
        if !replace(&self.state.last, &self.signed.body) {
            return Err(Error::CommitFailed);
        }
        self.state.last = self.signed.body;
        Ok(Committed {
            state: self.state,
            log_sig: self.signed.signature,
        })
    }
}

/// Sample the witness clock only after committing any advance, still under lock.
#[must_use]
pub struct Committed<'a> {
    state: &'a mut WitnessState,
    log_sig: &'a Signature,
}

pub enum Signing<'a> {
    Cached(CosignResponse<'a>),
    Request(SigningRequest<'a>),
}

impl<'a> Committed<'a> {
    /// Supply None for unavailable or unreliable time.
    pub fn at(self, now: Option<u64>) -> Result<Signing<'a>, Error> {
        let timestamp = now.ok_or(Error::ClockError)?;
        if self.state.reuse_response(timestamp)? {
            return Ok(Signing::Cached(self.state.last_response().unwrap()));
        }
        Ok(Signing::Request(SigningRequest {
            message: self.state.last.timestamped(timestamp),
            committed: self,
        }))
    }
}

/// A timestamped transcript for an external hedged ML-DSA-87 witness signer.
#[must_use]
pub struct SigningRequest<'a> {
    message: [u8; 8 + CheckpointBody::SIZE],
    committed: Committed<'a>,
}

impl<'a> SigningRequest<'a> {
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    pub fn context(&self) -> &'static [u8] {
        WITNESS_CONTEXT
    }

    /// Persist the entire record conditional on the same durable state,
    /// including the last signing time, before releasing the reply.
    pub fn finish(
        self,
        signature: &Signature,
        persist: impl FnOnce(&CheckpointBody, &[u8; LAST_SIGNED_SIZE]) -> bool,
    ) -> Result<CosignResponse<'a>, Error> {
        let Committed { state, log_sig } = self.committed;
        let mut bytes = Vec::with_capacity(LAST_SIGNED_SIZE);
        bytes.extend_from_slice(state.last.as_bytes());
        bytes.extend_from_slice(log_sig);
        bytes.extend_from_slice(&self.message[..8]);
        bytes.extend_from_slice(signature);
        let bytes: Box<[u8; LAST_SIGNED_SIZE]> = bytes.into_boxed_slice().try_into().unwrap();
        CosignResponse::parse(&bytes[SIGNED_SIZE..])?.verify(&state.witness, &state.last)?;
        if !persist(&state.last, &bytes) {
            return Err(Error::CommitFailed);
        }
        CosignResponse::parse(&state.last_signed.insert(bytes)[SIGNED_SIZE..])
    }
}
