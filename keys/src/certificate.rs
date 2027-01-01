//! Authenticated directory checkpoints (KEYS.md §§6.1–6.3).
//!
//! [Pins::verify] checks a certificate without consulting a clock or prior
//! checkpoint. Separately check extension with [Body::extend] or replay,
//! and evaluate [Certificate::observed_at] at each client commit.

pub use crate::checkpoint::{
    CosignResponse, Error, MAX_WITNESSES, Signature, WITNESS_MAX_AGE, WITNESS_RENEWAL,
};
use crate::{
    Event, Identity, VerifiedEvent, VerifyingKey87,
    checkpoint::{LOG_CONTEXT, Observations, SIG_SIZE, WITNESS_CONTEXT},
    directory::{self, Directory, MAX_PREFIX_BITS, Population, Summary},
    tlog::{Frontier, Hash, MAX_EXTENSION_ROOTS, empty_root, leaf_hash},
};
use std::collections::BTreeMap;

pub const MAX_BATCH_BYTES: usize = 64 * 1024 * 1024;

/// The unique canonical encoding of a checkpoint commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Body {
    log: Identity,
    size: u64,
    log_root: Hash,
    directory_root: Summary,
    population: Population,
}

impl Body {
    pub const PREFIX: usize = 216;
    pub const MAX_SIZE: usize = Self::PREFIX + MAX_PREFIX_BITS as usize * 8;

    pub fn genesis(log: &VerifyingKey87) -> Self {
        Self {
            log: Identity::from(log),
            size: 0,
            log_root: empty_root(),
            directory_root: Summary::genesis(),
            population: Population::default(),
        }
    }

    pub fn from_parts(
        log: Identity,
        size: u64,
        log_root: Hash,
        directory_root: Summary,
        population: Population,
    ) -> Result<Self, Error> {
        population
            .check_root(size, directory_root)
            .map_err(|_| Error::InvalidBody)?;
        if size == 0 && log_root != empty_root() {
            return Err(Error::InvalidGenesis);
        }
        Ok(Self {
            log,
            size,
            log_root,
            directory_root,
            population,
        })
    }

    pub fn from_replay(
        log: Identity,
        frontier: &Frontier,
        tree: &Directory,
    ) -> Result<Self, Error> {
        if frontier.size() != tree.size() {
            return Err(Error::InvalidBody);
        }
        Self::from_parts(
            log,
            tree.size(),
            frontier.root(),
            tree.root(),
            tree.population().clone(),
        )
    }

    pub fn log_id(&self) -> Identity {
        self.log
    }
    pub fn tree_size(&self) -> u64 {
        self.size
    }
    pub fn log_root(&self) -> &Hash {
        &self.log_root
    }
    pub fn directory_root(&self) -> Summary {
        self.directory_root
    }
    pub fn population(&self) -> &Population {
        &self.population
    }

    /// Determine framing from the count alone, including for skipped proofs.
    pub fn framed_len(prefix: &[u8]) -> Result<usize, Error> {
        let head = prefix
            .first_chunk::<{ Self::PREFIX }>()
            .ok_or(Error::Malformed)?;
        let n = u64::from_be_bytes(*head.last_chunk().unwrap());
        Ok(Self::PREFIX + 8 * usize::from(Population::depth_for(n)))
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::framed_len(bytes)? {
            return Err(Error::Malformed);
        }
        let log = Identity::from_bytes(*bytes.first_chunk().unwrap());
        let size = u64::from_be_bytes(bytes[64..72].try_into().unwrap());
        let log_root = bytes[72..136].try_into().unwrap();
        let directory_root = Summary {
            modified: u64::from_be_bytes(bytes[136..144].try_into().unwrap()),
            digest: bytes[144..208].try_into().unwrap(),
        };
        let mut rest = bytes[208..]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|v| u64::from_be_bytes(*v));
        let count = rest.next().unwrap();
        let population = Population::new(count, rest.collect(), directory_root.modified)
            .map_err(|_| Error::InvalidBody)?;
        Self::from_parts(log, size, log_root, directory_root, population)
    }

    pub fn encoded_len(&self) -> usize {
        Self::PREFIX + self.population.splits().len() * 8
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.log.as_bytes());
        out.extend_from_slice(&self.size.to_be_bytes());
        out.extend_from_slice(&self.log_root);
        self.directory_root.encode(out);
        out.extend_from_slice(&self.population.count().to_be_bytes());
        for split in self.population.splits() {
            out.extend_from_slice(&split.to_be_bytes());
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut bytes);
        bytes
    }

    pub fn timestamped(&self, time: u64) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(8 + self.encoded_len());
        bytes.extend_from_slice(&time.to_be_bytes());
        self.encode_into(&mut bytes);
        bytes
    }

    pub const LOG_CONTEXT: &'static [u8] = LOG_CONTEXT;
    pub const WITNESS_CONTEXT: &'static [u8] = WITNESS_CONTEXT;

    pub fn verify_log(&self, log: &VerifyingKey87, signature: &Signature) -> Result<(), Error> {
        if self.log != Identity::from(log) {
            return Err(Error::WrongLog);
        }
        log.verify(&self.encode(), LOG_CONTEXT, signature)
            .map_err(|_| Error::InvalidLogSignature)
    }

    pub fn verify_reply(
        &self,
        key: &VerifyingKey87,
        reply: CosignResponse<'_>,
    ) -> Result<(), Error> {
        check_reply(key, reply, &mut self.timestamped(0))
    }

    /// Structural successor checks. Growth still needs a compact extension
    /// or replay authenticated against this log root.
    pub fn check_successor(&self, old: &Body) -> Result<(), Error> {
        if self.log != old.log {
            return Err(Error::WrongLog);
        }
        let growth = self.size.checked_sub(old.size).ok_or(Error::Rollback)?;
        if growth == 0 {
            return if self == old {
                Ok(())
            } else {
                Err(Error::Equivocation)
            };
        }
        let added = self
            .population
            .count()
            .checked_sub(old.population.count())
            .ok_or(Error::InvalidBody)?;
        let new_splits = self
            .population
            .splits()
            .strip_prefix(old.population.splits())
            .ok_or(Error::InvalidBody)?;
        if added > growth
            || new_splits.first().is_some_and(|&s| s <= old.size)
            || (self.directory_root.modified <= old.size
                && (self.directory_root != old.directory_root || added != 0))
        {
            return Err(Error::InvalidBody);
        }
        Ok(())
    }

    pub fn check_frontier(&self, frontier: &Frontier) -> Result<(), Error> {
        if self.size != frontier.size() || self.log_root != frontier.root() {
            return Err(Error::InvalidLogRoot);
        }
        Ok(())
    }

    pub fn extend(
        &self,
        old: &Body,
        frontier: &Frontier,
        roots: &[Hash],
    ) -> Result<Frontier, Error> {
        self.check_successor(old)?;
        if frontier.size() != old.size {
            return Err(Error::InvalidLogRoot);
        }
        frontier
            .extend(&old.log_root, self.size, &self.log_root, roots)
            .map_err(|_| Error::InvalidProof)
    }
}

fn check_reply(
    key: &VerifyingKey87,
    reply: CosignResponse<'_>,
    message: &mut [u8],
) -> Result<(), Error> {
    message[..8].copy_from_slice(&reply.as_bytes()[..8]);
    key.verify(
        message,
        WITNESS_CONTEXT,
        reply.as_bytes().last_chunk().unwrap(),
    )
    .map_err(|_| Error::InvalidWitnessSignature)
}

/// Fixed deployment policy. All roles construct these pins out of band.
pub struct Pins<'a> {
    log: &'a VerifyingKey87,
    witnesses: BTreeMap<Identity, &'a VerifyingKey87>,
    k: usize,
    f: usize,
}

impl<'a> Pins<'a> {
    pub fn new(
        log: &'a VerifyingKey87,
        witnesses: impl IntoIterator<Item = &'a VerifyingKey87>,
        k: usize,
        f: usize,
    ) -> Result<Self, Error> {
        let mut trusted = BTreeMap::new();
        for key in witnesses {
            if trusted.len() == MAX_WITNESSES {
                return Err(Error::TooManyWitnesses);
            }
            if trusted.insert(Identity::from(key), key).is_some() {
                return Err(Error::DuplicateWitness);
            }
        }
        let n = trusted.len();
        // A quorum is mandatory. Two quorums must share more than f keys.
        if k == 0 || k > n || f >= k || 2 * k <= n + f {
            return Err(Error::InvalidPolicy);
        }
        if trusted.contains_key(&Identity::from(log)) {
            return Err(Error::RoleConflict);
        }
        Ok(Self {
            log,
            witnesses: trusted,
            k,
            f,
        })
    }

    pub fn log(&self) -> &'a VerifyingKey87 {
        self.log
    }
    pub fn witnesses(&self) -> &BTreeMap<Identity, &'a VerifyingKey87> {
        &self.witnesses
    }
    pub fn threshold(&self) -> usize {
        self.k
    }
    pub fn faults(&self) -> usize {
        self.f
    }
    pub fn bitmap_len(&self) -> usize {
        self.witnesses().len().div_ceil(8)
    }

    pub fn max_certificate_len(&self) -> usize {
        Body::MAX_SIZE
            + SIG_SIZE
            + self.bitmap_len()
            + self.witnesses().len() * CosignResponse::SIZE
    }

    pub fn max_catchup_len(&self) -> usize {
        8 + self.max_certificate_len() + 64 * MAX_EXTENSION_ROOTS
    }

    /// Reserve room for all late responses to the published checkpoint.
    pub fn validation_budget(&self, target: &Body) -> usize {
        MAX_BATCH_BYTES - (8 + target.encoded_len() + SIG_SIZE + 1) - self.max_catchup_len()
    }

    /// Check bitmap framing even in a redundant catch-up proof. This
    /// deliberately leaves quorum and signature checks to the verifier.
    pub fn signer_count(&self, bitmap: &[u8]) -> Result<usize, Error> {
        let n = self.witnesses().len();
        if bitmap.len() != self.bitmap_len()
            || (!n.is_multiple_of(8) && bitmap[bitmap.len() - 1] & (0xff >> (n % 8)) != 0)
        {
            return Err(Error::Malformed);
        }
        Ok(bitmap.iter().map(|b| b.count_ones() as usize).sum())
    }

    /// Assemble from the log's verified, persisted responses. Check the
    /// complete certificate before it can be published.
    pub fn assemble(
        &self,
        body: &Body,
        signature: &Signature,
        replies: &BTreeMap<Identity, CosignResponse<'_>>,
    ) -> Result<Vec<u8>, Error> {
        let mut out = body.encode();
        out.extend_from_slice(signature);
        let offset = out.len();
        out.resize(offset + self.bitmap_len(), 0);
        let mut count = 0;
        for (i, id) in self.witnesses().keys().enumerate() {
            if let Some(reply) = replies.get(id) {
                out[offset + i / 8] |= 0x80 >> (i % 8);
                out.extend_from_slice(reply.as_bytes());
                count += 1;
            }
        }
        if count != replies.len() {
            return Err(Error::InvalidPolicy);
        }
        self.verify(&out)?;
        Ok(out)
    }

    /// Verify an exact certificate under the pinned keys (§6.1, steps 1–5).
    pub fn verify<'b>(&self, bytes: &'b [u8]) -> Result<Certificate<'b>, Error> {
        let mut replies = BTreeMap::new();
        let mut times = Vec::new();
        let checked = self.check_signatures(bytes, None, |id, reply| {
            times.push(reply.timestamp());
            replies.insert(id, reply);
        })?;
        Ok(Certificate {
            body: checked.body,
            signature: checked.signature,
            replies,
            observations: Observations::new(times, self.threshold()),
            bytes,
        })
    }

    /// Check a catch-up certificate except for this witness's own reply.
    /// Supply the exact proposed target for a renewal. A present [Catchup::own]
    /// requires the durable self-signature check in §6.2 before reading roots.
    pub fn check_catchup<'b>(
        &self,
        bytes: &'b [u8],
        own: Identity,
        base: u64,
        renewal: Option<&Body>,
    ) -> Result<Catchup<'b>, Error> {
        if !self.witnesses().contains_key(&own) {
            return Err(Error::InvalidPolicy);
        }
        let checked = self.check_signatures(bytes, Some(own), |_, _| {})?;
        if checked.body.tree_size() != base || renewal.is_some_and(|body| *body != checked.body) {
            return Err(Error::InvalidBody);
        }
        Ok(checked)
    }

    fn check_signatures<'b>(
        &self,
        bytes: &'b [u8],
        defer: Option<Identity>,
        mut verified: impl FnMut(Identity, CosignResponse<'b>),
    ) -> Result<Catchup<'b>, Error> {
        let len = Body::framed_len(bytes)?;
        let (body, rest) = bytes.split_at_checked(len).ok_or(Error::Malformed)?;
        let (signature, rest) = rest.split_first_chunk().ok_or(Error::Malformed)?;
        let (bitmap, mut rest) = rest
            .split_at_checked(self.bitmap_len())
            .ok_or(Error::Malformed)?;
        let count = self.signer_count(bitmap)?;
        if rest.len() != count * CosignResponse::SIZE {
            return Err(Error::Malformed);
        }
        if count < self.threshold() {
            return Err(Error::InsufficientWitnesses);
        }
        if body[..Identity::SIZE] != *Identity::from(self.log).as_bytes() {
            return Err(Error::WrongLog);
        }
        let raw = body;
        let body = Body::parse(raw)?;
        self.log
            .verify(raw, LOG_CONTEXT, signature)
            .map_err(|_| Error::InvalidLogSignature)?;
        let mut message = body.timestamped(0);
        let mut own = None;
        for (i, (&id, &key)) in self.witnesses().iter().enumerate() {
            if bitmap[i / 8] & (0x80 >> (i % 8)) != 0 {
                let (raw, tail) = rest.split_at(CosignResponse::SIZE);
                rest = tail;
                let reply = CosignResponse::parse(raw)?;
                if defer == Some(id) {
                    own = Some(reply);
                } else {
                    check_reply(key, reply, &mut message)?;
                    verified(id, reply);
                }
            }
        }
        Ok(Catchup {
            body,
            signature,
            own,
        })
    }
}

/// A catch-up candidate with the log and all other witnesses verified.
/// If [Self::own] is present, persist the pending check under the signing
/// lock before calling [Body::verify_reply]. An invalid reply rejects the
/// proof. A valid reply ahead of durable state requires a signing halt.
#[derive(Debug)]
pub struct Catchup<'a> {
    body: Body,
    signature: &'a Signature,
    own: Option<CosignResponse<'a>>,
}

impl<'a> Catchup<'a> {
    pub fn body(&self) -> &Body {
        &self.body
    }

    pub fn signature(&self) -> &'a Signature {
        self.signature
    }

    pub fn own(&self) -> Option<CosignResponse<'a>> {
        self.own
    }
}

/// An exact certificate with a valid log signature and verified quorum.
#[derive(Debug)]
pub struct Certificate<'a> {
    body: Body,
    signature: &'a Signature,
    replies: BTreeMap<Identity, CosignResponse<'a>>,
    observations: Observations,
    bytes: &'a [u8],
}

impl<'a> Certificate<'a> {
    pub fn body(&self) -> &Body {
        &self.body
    }
    pub fn signature(&self) -> &'a Signature {
        self.signature
    }
    pub fn replies(&self) -> &BTreeMap<Identity, CosignResponse<'a>> {
        &self.replies
    }
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn observed_at(&self, now: u64) -> Option<u64> {
        self.observations.observed_at(now)
    }
}

/// Run standalone checks for each event, keeping the original order.
/// Directory replay and the log frontier still depend on that order.
pub fn verify_events<'a>(events: &[Event<'a>]) -> Result<Vec<VerifiedEvent<'a>>, Error> {
    #[cfg(feature = "parallel")]
    if events.len() >= 8 && rayon::current_num_threads() > 1 {
        use rayon::prelude::*;
        return events
            .par_iter()
            .map(|event| event.verify().map_err(|_| Error::InvalidEvent))
            .collect();
    }
    events
        .iter()
        .map(|event| event.verify().map_err(|_| Error::InvalidEvent))
        .collect()
}

/// Validate a nonempty advance (§6.2) without modifying the durable base.
/// The witness verifies the target log signature in the request header.
/// The log also runs this check *before* reserving and signing that body.
pub fn validate_batch(
    base: &Body,
    frontier: &Frontier,
    target: &Body,
    mut data: &[u8],
) -> Result<Frontier, Error> {
    base.check_frontier(frontier)?;
    if target.log != base.log {
        return Err(Error::WrongLog);
    }
    if target.size <= base.size {
        return Err(Error::InvalidBody);
    }
    if data.len() > MAX_BATCH_BYTES {
        return Err(Error::Malformed);
    }
    let mut next = frontier.clone();
    let mut events = Vec::new();
    for _ in base.size..target.size {
        let (event, rest) = Event::decode(data)
            .map_err(|_| Error::Malformed)?
            .ok_or(Error::Malformed)?;
        next.append(leaf_hash(event.as_bytes()))
            .map_err(|_| Error::InvalidLogRoot)?;
        events.push(event);
        data = rest;
    }
    target.check_frontier(&next)?;

    let verified = verify_events(&events)?;
    let mut ids: Vec<_> = verified.iter().map(|v| v.event().identity()).collect();
    ids.sort_unstable();
    ids.dedup();
    let mut tree = Directory::open(
        base.size,
        base.directory_root,
        base.population.clone(),
        &ids,
        data,
    )
    .map_err(|e| {
        if e == directory::Error::Malformed {
            Error::Malformed
        } else {
            Error::InvalidProof
        }
    })?;
    tree.append_batch(&verified)
        .map_err(|_| Error::InvalidProof)?;
    if &Body::from_replay(base.log, &next, &tree)? != target {
        return Err(Error::InvalidBody);
    }
    Ok(next)
}
