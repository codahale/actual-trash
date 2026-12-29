//! Blind witness protocol (KEYS.md §§6.2, 7.4).
//!
//! Parse and verify the request against a configured log before taking the
//! per-log lock. Hold that lock from reading durable state through persisting
//! the signed response. Both commit callbacks must compare the expected body
//! inside the durable transaction and return true only after successful commit.
//! On an uncertain outcome reload state before processing another request.

pub use crate::checkpoint::Error;
use crate::{
    Identity, VerifyingKey87,
    checkpoint::{
        CheckpointBody, SIG_SIZE, SIGNED_SIZE, Signature, SignedCheckpoint, WITNESS_CONTEXT,
    },
    tlog::{Frontier, Hash, MAX_CONSISTENCY_PROOF, verify_consistency},
};

const REQUEST_HEADER: usize = 9;
/// Exact length of a witness's last signed checkpoint (§7.4).
pub const RESPONSE_SIZE: usize = SIGNED_SIZE + SIG_SIZE;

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

/// Authenticated GET response. Freshness requires a direct, uncached origin
/// response, which must be established by the transport separately.
#[derive(Debug)]
pub struct WitnessCheckpoint<'a> {
    signed: SignedCheckpoint<'a>,
    bytes: &'a [u8; RESPONSE_SIZE],
}

impl<'a> WitnessCheckpoint<'a> {
    pub fn verify(
        bytes: &'a [u8],
        log: &VerifyingKey87,
        witness: &VerifyingKey87,
    ) -> Result<Self, Error> {
        let bytes: &[u8; RESPONSE_SIZE] = bytes.try_into().map_err(|_| Error::Malformed)?;
        let body = CheckpointBody::parse(&bytes[..CheckpointBody::SIZE])?;
        let signed = body
            .signing_request(log)?
            .finish(bytes[CheckpointBody::SIZE..SIGNED_SIZE].try_into().unwrap())?;
        body.verify_witness(witness, bytes.last_chunk().unwrap())?;
        Ok(Self { signed, bytes })
    }

    pub fn signed(&self) -> SignedCheckpoint<'a> {
        self.signed
    }

    pub fn signature(&self) -> &'a Signature {
        self.bytes.last_chunk().unwrap()
    }
}

/// One configured log. The signed response may lag the durable body after
/// a crash or a signer failure. Keep the two records separate.
pub struct WitnessState<'key> {
    witness: &'key VerifyingKey87,
    last: CheckpointBody,
    last_signed: Option<Box<[u8; RESPONSE_SIZE]>>,
}

impl<'key> WitnessState<'key> {
    pub fn genesis(log: &VerifyingKey87, witness: &'key VerifyingKey87) -> Self {
        Self {
            witness,
            last: CheckpointBody::from_frontier(log, &Frontier::default()),
            last_signed: None,
        }
    }

    /// Restore a trusted durable body and check any cached signatures. An
    /// older response is still served until a newer one is persisted.
    pub fn restore(
        log: &VerifyingKey87,
        witness: &'key VerifyingKey87,
        last: CheckpointBody,
        last_signed: Option<&[u8]>,
    ) -> Result<Self, Error> {
        if last.log_id() != Identity::from(log) {
            return Err(Error::WrongLog);
        }
        let last_signed = if let Some(bytes) = last_signed {
            let response = WitnessCheckpoint::verify(bytes, log, witness)?;
            last.check_successor(&response.signed.body)?;
            Some(Box::new(*response.bytes))
        } else {
            None
        };
        Ok(Self {
            witness,
            last,
            last_signed,
        })
    }

    pub fn last_body(&self) -> CheckpointBody {
        self.last
    }

    /// Read-only GET response. Return 404 for an unsigned or unknown log.
    pub fn last_signed(&self) -> Option<&[u8; RESPONSE_SIZE]> {
        self.last_signed.as_deref()
    }

    /// Evaluate a verified request against the locked, current state. An
    /// invalid proof is distinct from signed evidence of equivocation.
    pub fn plan<'a>(
        &'a mut self,
        request: VerifiedRequest<'a>,
    ) -> Result<Decision<'a, 'key>, Error> {
        let new = request.signed.body;
        new.check_successor(&self.last)?;
        let old = self.last.tree_size();
        if request.old_size != old {
            return Err(Error::Stale(old));
        }
        if new.tree_size() == old {
            if self
                .last_signed()
                .is_some_and(|bytes| bytes.starts_with(new.as_bytes()))
            {
                return Ok(Decision::Cached(
                    self.last_signed().unwrap().last_chunk().unwrap(),
                ));
            }
            return Ok(Decision::Sign(SigningRequest {
                state: self,
                signed: request.signed,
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
        Ok(Decision::Advance(Advance(SigningRequest {
            state: self,
            signed: request.signed,
        })))
    }
}

/// Only genesis and recovery can sign an already committed body directly.
pub enum Decision<'a, 'key> {
    Cached(&'a Signature),
    Sign(SigningRequest<'a, 'key>),
    Advance(Advance<'a, 'key>),
}

/// A proposed durable advance. No signing request is available until commit.
#[must_use]
pub struct Advance<'a, 'key>(SigningRequest<'a, 'key>);

impl<'a, 'key> Advance<'a, 'key> {
    /// Compare and replace the old durable body, preserving `last_signed`.
    pub fn commit(
        self,
        replace: impl FnOnce(&CheckpointBody, &CheckpointBody) -> bool,
    ) -> Result<SigningRequest<'a, 'key>, Error> {
        let request = self.0;
        if !replace(&request.state.last, &request.signed.body) {
            return Err(Error::CommitFailed);
        }
        request.state.last = request.signed.body;
        Ok(request)
    }
}

/// A committed body ready for an external hedged ML-DSA-87 witness signer.
#[must_use]
pub struct SigningRequest<'a, 'key> {
    state: &'a mut WitnessState<'key>,
    signed: SignedCheckpoint<'a>,
}

impl<'a> SigningRequest<'a, '_> {
    pub fn message(&self) -> &[u8] {
        self.signed.body.as_bytes()
    }

    pub fn context(&self) -> &'static [u8] {
        WITNESS_CONTEXT
    }

    /// Verify the signature and persist the GET response conditional on the
    /// durable body still matching. Only then return the raw POST response.
    pub fn finish(
        self,
        signature: &Signature,
        persist: impl FnOnce(&CheckpointBody, &[u8; RESPONSE_SIZE]) -> bool,
    ) -> Result<&'a Signature, Error> {
        self.signed
            .body
            .verify_witness(self.state.witness, signature)?;
        let mut bytes = Vec::with_capacity(RESPONSE_SIZE);
        bytes.extend_from_slice(self.message());
        bytes.extend_from_slice(self.signed.signature);
        bytes.extend_from_slice(signature);
        let bytes: Box<[u8; RESPONSE_SIZE]> = bytes.into_boxed_slice().try_into().unwrap();
        if !persist(&self.signed.body, &bytes) {
            return Err(Error::CommitFailed);
        }
        Ok(self.state.last_signed.insert(bytes).last_chunk().unwrap())
    }
}
