//! Signature encodings, errors and observation times shared by [crate::certificate].

use crate::VerifyingKey87;

/// Maximum number of pinned witnesses.
pub const MAX_WITNESSES: usize = 256;
/// A pure-mode ML-DSA-87 signature.
pub type Signature = [u8; VerifyingKey87::SIGNATURE_SIZE];
pub(crate) const SIG_SIZE: usize = VerifyingKey87::SIGNATURE_SIZE;
/// Maximum age in seconds at sync commit.
pub const WITNESS_MAX_AGE: u64 = 300;
/// Minimum interval in seconds between signatures on an unchanged body.
pub const WITNESS_RENEWAL: u64 = 60;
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
        })
    }
}

impl std::error::Error for Error {}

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
}

#[derive(Debug)]
pub(crate) struct Observations {
    times: Vec<u64>,
    k: usize,
}

impl Observations {
    pub(crate) fn new(mut times: Vec<u64>, k: usize) -> Self {
        times.sort_unstable();
        Self { times, k }
    }

    pub(crate) fn observed_at(&self, now: u64) -> Option<u64> {
        let end = self.times.partition_point(|&t| t <= now);
        let time = self.times[end.checked_sub(self.k)?];
        (now - time <= WITNESS_MAX_AGE).then_some(time)
    }
}
