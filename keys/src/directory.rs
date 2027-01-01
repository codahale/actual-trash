//! Indexed identity state and owner audit histories (KEYS.md §§4.2, 5.1–5.2).

use crate::{
    Identity, VerifiedEvent,
    tlog::{Hash, leaf_hash},
};
use verified_garbage::hashes::sha512::Sha512;

mod paths;
mod proof;
mod tree;
pub use paths::{Fork, PathSource, PathView};
pub use proof::{
    Bucket, OpeningCheck, Openings, group_proof_limit, group_targets, opening_bitmap_len,
    opening_sibling_count, verify_group, verify_group_with,
};
pub use tree::{Directory, MAX_PREFIX_BITS, Population, Prefix, Summary};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Malformed,
    InvalidLeaf,
    InvalidPopulation,
    InvalidProof,
    InvalidPrefix,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed directory data",
            Self::InvalidLeaf => "inconsistent directory leaf",
            Self::InvalidPopulation => "inconsistent directory population or split history",
            Self::InvalidProof => "invalid directory proof",
            Self::InvalidPrefix => "invalid directory prefix",
        })
    }
}

impl std::error::Error for Error {}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (field, rest) = input.split_first_chunk().ok_or(Error::Malformed)?;
    *input = rest;
    Ok(*field)
}

fn number(input: &mut &[u8]) -> Result<u64, Error> {
    Ok(u64::from_be_bytes(take(input)?))
}

/// Effective binding. Only the hash of an encryption key enters the map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    Absent,
    Active {
        index: u64,
        seq: u64,
        hash: Hash,
        ek_hash: Option<Hash>,
    },
    Revoked {
        index: u64,
        count: u64,
        hash: Hash,
    },
}

impl Value {
    pub fn encode(&self, out: &mut Vec<u8>) {
        let (tag, index, counter, hash, key) = match self {
            Self::Absent => return out.push(0),
            Self::Active {
                index,
                seq,
                hash,
                ek_hash,
            } => (
                if ek_hash.is_some() { 2 } else { 1 },
                index,
                seq,
                hash,
                ek_hash.as_ref(),
            ),
            Self::Revoked { index, count, hash } => (3, index, count, hash, None),
        };
        out.push(tag);
        out.extend_from_slice(&index.to_be_bytes());
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(hash);
        if let Some(key) = key {
            out.extend_from_slice(key);
        }
    }

    fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        let [tag] = take(input)?;
        match tag {
            0 => Ok(Self::Absent),
            1 | 2 => Ok(Self::Active {
                index: number(input)?,
                seq: number(input)?,
                hash: take(input)?,
                ek_hash: (tag == 2).then(|| take(input)).transpose()?,
            }),
            3 => Ok(Self::Revoked {
                index: number(input)?,
                count: number(input)?,
                hash: take(input)?,
            }),
            _ => Err(Error::Malformed),
        }
    }

    /// Effective event count. Reject a sequence with no representable count.
    pub fn count(&self) -> Result<u64, Error> {
        match self {
            Self::Absent => Ok(0),
            Self::Active { seq, .. } => seq.checked_add(1).ok_or(Error::InvalidLeaf),
            Self::Revoked { count, .. } => Ok(*count),
        }
    }

    pub fn index(&self) -> Option<u64> {
        match self {
            Self::Absent => None,
            Self::Active { index, .. } | Self::Revoked { index, .. } => Some(*index),
        }
    }
}

/// One fingerprint's combined directory entry and audit state. A zero
/// position represents a missing leaf. An absent value can have a history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub id: Identity,
    pub value: Value,
    pub modified: u64,
    pub head: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Effective,
    HistoryOnly,
    RepeatedRevoke,
}

impl Leaf {
    pub fn empty(id: Identity) -> Self {
        let mut h = Sha512::default();
        h.update(b"actual-trash-v1 hash:audit:start");
        h.update(id.as_bytes());
        Self {
            id,
            value: Value::Absent,
            modified: 0,
            head: h.finalize(),
        }
    }

    pub fn validate(&self, size: u64) -> Result<(), Error> {
        if self.modified > size || (self.modified == 0 && *self != Self::empty(self.id)) {
            return Err(Error::InvalidLeaf);
        }
        if let Some(index) = self.value.index() {
            let count = self.value.count()?;
            if index >= self.modified || count == 0 || count - 1 > index {
                return Err(Error::InvalidLeaf);
            }
        }
        Ok(())
    }

    /// Consume one prior leaf, leaving any remaining leaves or proof intact.
    pub fn decode_prior(id: Identity, size: u64, input: &mut &[u8]) -> Result<Self, Error> {
        let modified = number(input)?;
        if modified == 0 {
            return Ok(Self::empty(id));
        }
        let leaf = Self {
            id,
            modified,
            value: Value::decode(input)?,
            head: take(input)?,
        };
        leaf.validate(size)?;
        Ok(leaf)
    }

    pub fn encode_prior(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.modified.to_be_bytes());
        if self.modified != 0 {
            self.value.encode(out);
            out.extend_from_slice(&self.head);
        }
    }

    /// Apply one occurrence at its global zero-based index. Duplicate bytes
    /// at different indices can have different effects. Errors leave self intact.
    pub fn apply(&mut self, index: u64, verified: &VerifiedEvent<'_>) -> Result<Effect, Error> {
        let event = verified.event();
        if event.identity() != self.id {
            return Err(Error::InvalidLeaf);
        }
        self.validate(index)?;
        let position = index.checked_add(1).ok_or(Error::InvalidLeaf)?;
        if event.is_revoke() && matches!(self.value, Value::Revoked { .. }) {
            return Ok(Effect::RepeatedRevoke);
        }
        let hash = leaf_hash(event.as_bytes());
        let next = if let Some((seq, previous)) = event.publication() {
            let ek_hash = verified.ek_hash;
            let effective = match self.value {
                Value::Absent => seq == 0,
                Value::Active {
                    seq: old,
                    hash,
                    ek_hash: old_key,
                    ..
                } => old.checked_add(1) == Some(seq) && previous == &hash && ek_hash != old_key,
                Value::Revoked { .. } => false,
            };
            effective.then_some(Value::Active {
                index,
                seq,
                hash,
                ek_hash,
            })
        } else {
            let count = self
                .value
                .count()?
                .checked_add(1)
                .ok_or(Error::InvalidLeaf)?;
            Some(Value::Revoked { index, count, hash })
        };
        let mut h = Sha512::default();
        h.update(b"actual-trash-v1 hash:audit:step");
        h.update(&self.head);
        h.update(&index.to_be_bytes());
        h.update(&hash);
        self.head = h.finalize();
        self.modified = position;
        if let Some(value) = next {
            self.value = value;
            Ok(Effect::Effective)
        } else {
            Ok(Effect::HistoryOnly)
        }
    }
}
