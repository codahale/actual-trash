//! Signature primitives and the checkpoint API used by the tile-based callers.
//! See [crate::certificate] for authenticated directory checkpoints.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Identity, VerifyingKey87,
    tlog::{Frontier, Hash, empty_root},
};

/// Maximum number of pinned witnesses.
pub const MAX_WITNESSES: usize = 256;
/// A pure-mode ML-DSA-87 signature.
pub type Signature = [u8; VerifyingKey87::SIGNATURE_SIZE];
pub(crate) const SIG_SIZE: usize = VerifyingKey87::SIGNATURE_SIZE;
/// Checkpoint body and log signature, before the witness count.
pub const SIGNED_SIZE: usize = CheckpointBody::SIZE + SIG_SIZE;
const HEADER: usize = SIGNED_SIZE + 2;
/// Maximum age in seconds at sync commit.
pub const WITNESS_MAX_AGE: u64 = 300;
/// Minimum interval in seconds between signatures on an unchanged body.
pub const WITNESS_RENEWAL: u64 = 60;
/// One witness identity and its timestamped signature.
pub const COSIGNATURE_SIZE: usize = Identity::SIZE + CosignResponse::SIZE;
pub(crate) const LOG_CONTEXT: &[u8] = b"actual-trash-v1 sig:log:checkpoint";
pub(crate) const WITNESS_CONTEXT: &[u8] = b"actual-trash-v1 sig:log:witness";

/// Failures shared by log, witness, and client operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Malformed,
    InvalidGenesis,
    InvalidBody,
    InvalidEvent,
    InvalidLogRoot,
    WrongLog,
    InvalidLogSignature,
    InvalidWitnessSignature,
    DuplicateWitness,
    RoleConflict,
    TooManyWitnesses,
    InvalidPolicy,
    InsufficientWitnesses,
    Rollback,
    Equivocation,
    InvalidProof,
    /// Return the durable tree size as eight big-endian bytes (§7.4).
    Stale(u64),
    ClockError,
    /// The caller could not confirm the required durable write.
    CommitFailed,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed checkpoint or witness message",
            Self::InvalidGenesis => "incorrect genesis root",
            Self::InvalidBody => "inconsistent checkpoint body",
            Self::InvalidEvent => "invalid event in checkpoint",
            Self::InvalidLogRoot => "log root does not match frontier",
            Self::WrongLog => "checkpoint belongs to a different log",
            Self::InvalidLogSignature => "invalid log signature",
            Self::InvalidWitnessSignature => "invalid witness signature",
            Self::DuplicateWitness => "duplicate witness",
            Self::RoleConflict => "log and witness must use different signing keys",
            Self::TooManyWitnesses => "too many witness entries",
            Self::InvalidPolicy => "invalid witness threshold or fault bound",
            Self::InsufficientWitnesses => "witness threshold unmet",
            Self::Rollback => "checkpoint size decreased",
            Self::Equivocation => "conflicting checkpoints at the same tree size",
            Self::InvalidProof => "invalid checkpoint proof",
            Self::Stale(size) => {
                return write!(f, "witness requires a proof from tree size {size}");
            }
            Self::ClockError => "witness clock unavailable or regressed",
            Self::CommitFailed => "witness state commit failed",
        })
    }
}

impl std::error::Error for Error {}

/// Checkpoint body signed by the log and timestamped by its witnesses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointBody([u8; 136]);

impl CheckpointBody {
    pub const SIZE: usize = 136;

    pub fn from_frontier(log: &VerifyingKey87, frontier: &Frontier) -> Self {
        let mut bytes = [0; Self::SIZE];
        bytes[..64].copy_from_slice(Identity::from(log).as_bytes());
        bytes[64..72].copy_from_slice(&frontier.size().to_be_bytes());
        bytes[72..].copy_from_slice(&frontier.root());
        Self(bytes)
    }

    /// Parse an unauthenticated body, checking the unique genesis root.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let body = Self(bytes.try_into().map_err(|_| Error::Malformed)?);
        if body.tree_size() == 0 && *body.root() != empty_root() {
            return Err(Error::InvalidGenesis);
        }
        Ok(body)
    }

    pub fn as_bytes(&self) -> &[u8; Self::SIZE] {
        &self.0
    }

    pub fn log_id(&self) -> Identity {
        Identity::from_bytes(*self.0.first_chunk().unwrap())
    }

    pub fn tree_size(&self) -> u64 {
        u64::from_be_bytes(self.0[64..72].try_into().unwrap())
    }

    pub fn root(&self) -> &Hash {
        self.0.last_chunk().unwrap()
    }

    pub(crate) fn check_successor(&self, old: &Self) -> Result<(), Error> {
        if self.log_id() != old.log_id() {
            return Err(Error::WrongLog);
        }
        if self.tree_size() < old.tree_size() {
            return Err(Error::Rollback);
        }
        if self.tree_size() == old.tree_size() && self != old {
            return Err(Error::Equivocation);
        }
        Ok(())
    }

    pub fn signing_request(self, log: &VerifyingKey87) -> Result<LogSigningRequest<'_>, Error> {
        if self.log_id() != Identity::from(log) {
            return Err(Error::WrongLog);
        }
        Ok(LogSigningRequest { body: self, log })
    }

    pub(crate) fn timestamped(&self, timestamp: u64) -> [u8; 8 + Self::SIZE] {
        let mut message = [0; 8 + Self::SIZE];
        message[..8].copy_from_slice(&timestamp.to_be_bytes());
        message[8..].copy_from_slice(self.as_bytes());
        message
    }
}

/// Exact POST /cosign reply. Parsing alone does not authenticate the time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CosignResponse<'a>(&'a [u8; 8 + SIG_SIZE]);

impl<'a> CosignResponse<'a> {
    pub const SIZE: usize = 8 + SIG_SIZE;

    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        Ok(Self(bytes.try_into().map_err(|_| Error::Malformed)?))
    }

    pub fn as_bytes(&self) -> &'a [u8; 8 + SIG_SIZE] {
        self.0
    }

    pub fn timestamp(&self) -> u64 {
        u64::from_be_bytes(*self.0.first_chunk().unwrap())
    }

    pub fn verify(&self, key: &VerifyingKey87, body: &CheckpointBody) -> Result<(), Error> {
        key.verify(
            &body.timestamped(self.timestamp()),
            WITNESS_CONTEXT,
            self.0.last_chunk().unwrap(),
        )
        .map_err(|_| Error::InvalidWitnessSignature)
    }
}

/// Supply the message and context to an external hedged ML-DSA-87 signer.
pub struct LogSigningRequest<'a> {
    body: CheckpointBody,
    log: &'a VerifyingKey87,
}

impl LogSigningRequest<'_> {
    pub fn message(&self) -> &[u8] {
        self.body.as_bytes()
    }

    pub fn context(&self) -> &'static [u8] {
        LOG_CONTEXT
    }

    /// Verify a newly produced or previously stored log signature.
    pub fn finish(self, signature: &Signature) -> Result<SignedCheckpoint<'_>, Error> {
        self.log
            .verify(self.message(), self.context(), signature)
            .map_err(|_| Error::InvalidLogSignature)?;
        Ok(SignedCheckpoint {
            body: self.body,
            signature,
        })
    }
}

/// A verified log signature, without a witness threshold check.
#[derive(Clone, Copy, Debug)]
pub struct SignedCheckpoint<'a> {
    pub(crate) body: CheckpointBody,
    pub(crate) signature: &'a Signature,
}

impl<'a> SignedCheckpoint<'a> {
    pub fn body(&self) -> CheckpointBody {
        self.body
    }

    pub fn signature(&self) -> &'a Signature {
        self.signature
    }
}

/// Accumulate verified replies for one fixed, log-signed body.
#[derive(Clone)]
pub struct CheckpointBuilder {
    body: CheckpointBody,
    witnesses: BTreeSet<Identity>,
    bytes: Vec<u8>,
}

impl CheckpointBuilder {
    pub fn new(signed: SignedCheckpoint<'_>) -> Self {
        let mut bytes = Vec::with_capacity(HEADER);
        bytes.extend_from_slice(signed.body.as_bytes());
        bytes.extend_from_slice(signed.signature);
        bytes.extend_from_slice(&0u16.to_be_bytes());
        Self {
            body: signed.body,
            witnesses: BTreeSet::new(),
            bytes,
        }
    }

    /// Check a raw cosign response against its configured key. Rejected replies
    /// leave the checkpoint unchanged, so collection can continue.
    pub fn add(&mut self, key: &VerifyingKey87, reply: &[u8]) -> Result<(), Error> {
        if self.witnesses.len() == MAX_WITNESSES {
            return Err(Error::TooManyWitnesses);
        }
        CosignResponse::parse(reply)?.verify(key, &self.body)?;
        let id = Identity::from(key);
        if !self.witnesses.insert(id) {
            return Err(Error::DuplicateWitness);
        }
        self.bytes.extend_from_slice(id.as_bytes());
        self.bytes.extend_from_slice(reply);
        self.bytes[SIGNED_SIZE..HEADER]
            .copy_from_slice(&(self.witnesses.len() as u16).to_be_bytes());
        Ok(())
    }

    /// Only for replacing an already verified published representation.
    pub(crate) fn renew(&mut self, key: &VerifyingKey87, reply: &[u8]) -> Result<bool, Error> {
        let id = Identity::from(key);
        let existing = self.witnesses.contains(&id);
        if !existing && self.witnesses.len() < MAX_WITNESSES {
            self.add(key, reply)?;
            return Ok(true);
        }
        let new = CosignResponse::parse(reply)?;
        new.verify(key, &self.body)?;
        let (entries, _) = self.bytes[HEADER..].as_chunks_mut::<COSIGNATURE_SIZE>();
        let entry = if existing {
            entries
                .iter_mut()
                .find(|entry| entry.starts_with(id.as_bytes()))
        } else {
            // The policy can have more pins than fit on the wire.
            entries
                .iter_mut()
                .min_by_key(|entry| CosignResponse(entry.last_chunk().unwrap()).timestamp())
        }
        .unwrap();
        let (signer, old) = entry.split_first_chunk_mut::<{ Identity::SIZE }>().unwrap();
        if new.timestamp() <= CosignResponse::parse(old)?.timestamp() {
            return Ok(false);
        }
        if !existing {
            self.witnesses.remove(&Identity::from_bytes(*signer));
            self.witnesses.insert(id);
            signer.copy_from_slice(id.as_bytes());
        }
        old.copy_from_slice(reply);
        Ok(true)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn signed(&self) -> SignedCheckpoint<'_> {
        SignedCheckpoint {
            body: self.body,
            signature: self.bytes[CheckpointBody::SIZE..SIGNED_SIZE]
                .try_into()
                .unwrap(),
        }
    }

    pub(crate) fn witnesses(&self) -> &BTreeSet<Identity> {
        &self.witnesses
    }
}

/// Local trust configuration. For a common threshold, two quorums must
/// intersect in more than `f` witnesses. Use `k = f = 0` to opt out.
#[derive(Clone)]
pub struct WitnessPolicy<'a> {
    trusted: BTreeMap<Identity, &'a VerifyingKey87>,
    k: usize,
    f: usize,
}

/// Minimum shared keys across any two quorums (§§6.1, 10.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyOverlap {
    pub quorums: usize,
}

impl PolicyOverlap {
    /// Supply an independent bound on shared witnesses with compromised keys
    /// or lost state across both policies. For freshness, also count witnesses
    /// whose clocks may have exceeded the assumed error bound when signing.
    pub fn tolerates(self, shared_faults: usize) -> bool {
        self.quorums > shared_faults
    }
}

impl<'a> WitnessPolicy<'a> {
    /// Compare pinned keys, counting replacement keys as distinct. The
    /// caller must check the log identity and compare every pair of policies
    /// that may coexist, including policies retained by offline clients.
    pub fn overlap(&self, other: &WitnessPolicy<'_>) -> PolicyOverlap {
        let union = self.trusted.len()
            + other
                .trusted
                .keys()
                .filter(|id| !self.trusted.contains_key(id))
                .count();
        PolicyOverlap {
            quorums: (self.k + other.k).saturating_sub(union),
        }
    }

    pub(crate) fn trusted(&self) -> &BTreeMap<Identity, &'a VerifyingKey87> {
        &self.trusted
    }

    /// Distinct configured identities in canonical order.
    pub fn witness_ids(&self) -> impl Iterator<Item = Identity> + '_ {
        self.trusted.keys().copied()
    }

    /// Check the local deployment before provisioning a log or client store.
    pub fn check_log(&self, log: &VerifyingKey87) -> Result<(), Error> {
        if self.trusted.contains_key(&Identity::from(log)) {
            return Err(Error::RoleConflict);
        }
        Ok(())
    }

    /// Required cosignatures, or zero for an explicit opt-out.
    pub fn threshold(&self) -> usize {
        self.k
    }

    pub fn new(
        keys: impl IntoIterator<Item = &'a VerifyingKey87>,
        k: usize,
        f: usize,
    ) -> Result<Self, Error> {
        let mut trusted = BTreeMap::new();
        for key in keys {
            if trusted.insert(Identity::from(key), key).is_some() {
                return Err(Error::DuplicateWitness);
            }
        }
        let n = trusted.len();
        if k == 0 {
            if f != 0 {
                return Err(Error::InvalidPolicy);
            }
        } else if k > n.min(MAX_WITNESSES) || f >= k || n - k >= k - f {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self { trusted, k, f })
    }

    /// Configured bound on faulty witnesses.
    pub fn faults(&self) -> usize {
        self.f
    }
}

/// A framed checkpoint borrowing the original signatures and witness entries.
#[derive(Debug)]
pub struct WitnessedCheckpoint<'a> {
    bytes: &'a [u8],
    body: CheckpointBody,
}

impl<'a> WitnessedCheckpoint<'a> {
    /// Upper bound for a checkpoint response including untrusted signatures.
    pub const MAX_SIZE: usize = HEADER + MAX_WITNESSES * COSIGNATURE_SIZE;

    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let header = bytes.get(..HEADER).ok_or(Error::Malformed)?;
        let count = u16::from_be_bytes(*header.last_chunk().unwrap()) as usize;
        if count > MAX_WITNESSES {
            return Err(Error::TooManyWitnesses);
        }
        if bytes.len() != HEADER + count * COSIGNATURE_SIZE {
            return Err(Error::Malformed);
        }
        let body = CheckpointBody::parse(&header[..CheckpointBody::SIZE])?;
        Ok(Self { bytes, body })
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    fn signed(&self, log: &VerifyingKey87) -> Result<SignedCheckpoint<'a>, Error> {
        let signature = self.bytes[CheckpointBody::SIZE..SIGNED_SIZE]
            .try_into()
            .unwrap();
        self.body.signing_request(log)?.finish(signature)
    }

    fn entries(&self) -> impl Iterator<Item = (Identity, CosignResponse<'a>)> {
        self.bytes[HEADER..]
            .as_chunks::<COSIGNATURE_SIZE>()
            .0
            .iter()
            .map(|entry| {
                (
                    Identity::from_bytes(*entry.first_chunk().unwrap()),
                    CosignResponse(entry.last_chunk().unwrap()),
                )
            })
    }

    /// A log may have saved fewer than k replies, but every saved entry
    /// must come from one of its configured witnesses.
    pub(crate) fn resume(
        self,
        log: &VerifyingKey87,
        policy: &WitnessPolicy<'_>,
    ) -> Result<CheckpointBuilder, Error> {
        let mut builder = CheckpointBuilder::new(self.signed(log)?);
        for (id, response) in self.entries() {
            builder.add(
                policy.trusted.get(&id).ok_or(Error::InvalidPolicy)?,
                response.as_bytes(),
            )?;
        }
        Ok(builder)
    }

    /// Check every trusted entry, even after reaching the threshold.
    pub fn verify(
        self,
        log: &VerifyingKey87,
        policy: &WitnessPolicy<'_>,
        previous: Option<&CheckpointBody>,
    ) -> Result<VerifiedCheckpoint<'a>, Error> {
        policy.check_log(log)?;
        let signed = self.signed(log)?;
        let mut seen = BTreeSet::new();
        let mut times = Vec::new();
        for (id, response) in self.entries() {
            if !seen.insert(id) {
                return Err(Error::DuplicateWitness);
            }
            if let Some(key) = policy.trusted.get(&id) {
                response.verify(key, &self.body)?;
                times.push(response.timestamp());
            }
        }
        if times.len() < policy.k {
            return Err(Error::InsufficientWitnesses);
        }
        if let Some(old) = previous {
            self.body.check_successor(old)?;
        }
        Ok(VerifiedCheckpoint {
            observations: Observations::new(times, policy.k),
            signed,
            bytes: self.bytes,
        })
    }
}

/// Authenticated under a local policy. Growth still requires event replay.
#[derive(Debug)]
pub struct VerifiedCheckpoint<'a> {
    pub(crate) observations: Observations,
    signed: SignedCheckpoint<'a>,
    bytes: &'a [u8],
}

#[derive(Debug)]
pub(crate) struct Observations {
    times: Vec<u64>,
    pub(crate) k: usize,
}

impl Observations {
    pub(crate) fn new(mut times: Vec<u64>, k: usize) -> Self {
        times.sort_unstable();
        Self { times, k }
    }

    pub(crate) fn observed_at(&self, now: u64) -> Option<u64> {
        let end = self.times.partition_point(|&t| t <= now);
        if self.k == 0 || end < self.k {
            return None;
        }
        let time = self.times[end - self.k];
        (now - time <= WITNESS_MAX_AGE).then_some(time)
    }
}

impl<'a> VerifiedCheckpoint<'a> {
    /// Oldest observation among the newest qualifying quorum, if any.
    pub fn observed_at(&self, now: u64) -> Option<u64> {
        self.observations.observed_at(now)
    }

    pub fn body(&self) -> CheckpointBody {
        self.signed.body
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}
