//! Two durable copies of the commit generation. The primary slot names its
//! predecessor by digest. The independent slot attests the complete primary
//! slot, including that link. Keep the latter outside the primary restore
//! domain. The caller serializes access to each log and witness pair.

use super::Record;
use crate::{
    Error, Result,
    slots::{Role, Slot, Slots},
};
use actual_trash_keys::{
    Identity, VerifyingKey87,
    certificate::{Body, CosignResponse, Pins},
    tlog::{Frontier, Hash},
};
use std::{fs::File, path::Path};
use verified_garbage::hashes::sha512::Sha512;

const MAGIC: &[u8] = b"ATVR\x01";
const SIGNED: u8 = 1;
const TIME: u8 = 2;
const REPLY: u8 = 4;
const HALTED: u8 = 8;
const INTENT: u8 = 16;

/// Also used when exporting a complete record for operator recovery.
/// The body size and popcount determine the body and frontier boundaries.
pub(super) fn encode_record(record: &Record) -> Vec<u8> {
    let mut out = Vec::from(MAGIC);
    let flag = |present: bool, bit| if present { bit } else { 0 };
    out.push(
        flag(record.log_sig.is_some(), SIGNED)
            | flag(record.last_signed.is_some(), TIME)
            | flag(record.reply.is_some(), REPLY)
            | flag(record.halted, HALTED)
            | flag(record.intent.is_some(), INTENT),
    );
    out.extend_from_slice(&record.body.encode());
    out.extend_from_slice(record.frontier.roots().as_flattened());
    if let Some(signature) = &record.log_sig {
        out.extend_from_slice(signature.as_slice());
    }
    if let Some(time) = record.last_signed {
        out.extend_from_slice(&time.to_be_bytes());
    }
    if let Some(reply) = &record.reply {
        out.extend_from_slice(reply.as_slice());
    }
    if let Some((body, reply)) = &record.intent {
        out.extend_from_slice(&body.encode());
        out.extend_from_slice(reply.as_slice());
    }
    out
}

fn body_from(input: &mut &[u8]) -> Result<Body> {
    let len = Body::framed_len(input).map_err(|_| Error::Corrupt)?;
    let bytes = input.split_off(..len).ok_or(Error::Corrupt)?;
    Body::parse(bytes).map_err(|_| Error::Corrupt)
}

fn fixed<const N: usize>(input: &mut &[u8]) -> Result<Box<[u8; N]>> {
    let bytes = input.split_off(..N).ok_or(Error::Corrupt)?;
    Box::<[u8]>::from(bytes)
        .try_into()
        .map_err(|_| Error::Corrupt)
}

/// Decode framing only. The caller checks the record against its pinned keys.
pub(super) fn decode_record(bytes: &[u8]) -> Result<Record> {
    let mut input = bytes.strip_prefix(MAGIC).ok_or(Error::Schema)?;
    let flags = *input.split_off_first().ok_or(Error::Corrupt)?;
    if flags & !(SIGNED | TIME | REPLY | HALTED | INTENT) != 0 {
        return Err(Error::Corrupt);
    }
    let body = body_from(&mut input)?;
    let size = body.tree_size();
    let roots = input
        .split_off(..size.count_ones() as usize * size_of::<Hash>())
        .ok_or(Error::Corrupt)?;
    let frontier = Frontier::restore(size, roots.as_chunks::<64>().0)?;
    let log_sig = (flags & SIGNED != 0)
        .then(|| fixed(&mut input))
        .transpose()?;
    let last_signed = if flags & TIME != 0 {
        let time = input.split_off(..8).ok_or(Error::Corrupt)?;
        Some(u64::from_be_bytes(time.try_into().unwrap()))
    } else {
        None
    };
    let reply = (flags & REPLY != 0)
        .then(|| fixed(&mut input))
        .transpose()?;
    let intent = if flags & INTENT != 0 {
        Some((body_from(&mut input)?, fixed(&mut input)?))
    } else {
        None
    };
    if !input.is_empty() {
        return Err(Error::Corrupt);
    }
    Ok(Record {
        body,
        frontier,
        log_sig,
        last_signed,
        reply,
        halted: flags & HALTED != 0,
        intent,
    })
}

pub(super) fn binding(pins: &Pins<'_>, own: &VerifyingKey87) -> Result<[Hash; 2]> {
    let id = Identity::from(own);
    if !pins.witnesses().contains_key(&id) {
        return Err(Error::Configuration);
    }
    let mut hash = Sha512::default();
    hash.update(MAGIC);
    hash.update(id.as_bytes());
    hash.update(&(pins.threshold() as u16).to_be_bytes());
    hash.update(&(pins.faults() as u16).to_be_bytes());
    for witness in pins.witnesses().keys() {
        hash.update(witness.as_bytes());
    }
    Ok([*Identity::from(pins.log()).as_bytes(), hash.finalize()])
}

fn payload(previous: &Hash, record: &Record, restore: bool) -> Vec<u8> {
    let mut out = previous.to_vec();
    out.push(u8::from(restore));
    out.extend_from_slice(&encode_record(record));
    out
}

fn transition(old: &Record, new: &Record, restore: bool) -> bool {
    if restore {
        old.halted
            && new.follows(old)
            && new.last_signed >= old.last_signed
            && new.body.check_successor(&old.body).is_ok()
    } else {
        !old.halted && new.follows(old)
    }
}

struct Snapshot {
    previous: Hash,
    restore: bool,
    state: Record,
}

impl Snapshot {
    fn decode(slot: &Slot<'_>, pins: &Pins<'_>, own: &VerifyingKey87) -> Result<Self> {
        let (previous, rest) = slot
            .payload
            .split_first_chunk::<64>()
            .ok_or(Error::Corrupt)?;
        let (tag, data) = rest.split_first().ok_or(Error::Corrupt)?;
        let restore = match tag {
            0 => false,
            1 => true,
            _ => return Err(Error::Corrupt),
        };
        let state = decode_record(data)?;
        state.check(pins, own)?;
        if slot.generation == 0
            && (*previous != [0; 64] || restore || state != Record::genesis(pins.log()))
        {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            previous: *previous,
            restore,
            state,
        })
    }
}

pub(super) struct Store {
    primary: Slots,
    independent: Slots,
    state: Record,
    generation: u64,
    digest: Hash,
    scratch: Vec<u8>,
    failed: bool,
}

impl Store {
    pub(super) fn create(
        path: &Path,
        independent: &Path,
        pins: &Pins<'_>,
        own: &VerifyingKey87,
    ) -> Result<Self> {
        if path == independent || independent.try_exists()? {
            return Err(Error::Configuration);
        }
        let binding = binding(pins, own)?;
        let data = payload(&[0; 64], &Record::genesis(pins.log()), false);
        let primary = Slots::open(path, Role::Validator, binding, Some(&data))?;
        let digest = primary.candidates()?.1.digest;
        let independent = Slots::open(independent, Role::Record, binding, Some(digest))?;
        Self::recover(primary, independent, pins, own)
    }

    pub(super) fn open(
        path: &Path,
        independent: &Path,
        pins: &Pins<'_>,
        own: &VerifyingKey87,
    ) -> Result<Self> {
        if path == independent {
            return Err(Error::Configuration);
        }
        let binding = binding(pins, own)?;
        let primary = Slots::open(path, Role::Validator, binding, None)?;
        let independent = Slots::open(independent, Role::Record, binding, None)?;
        Self::recover(primary, independent, pins, own)
    }

    fn recover(
        primary: Slots,
        independent: Slots,
        pins: &Pins<'_>,
        own: &VerifyingKey87,
    ) -> Result<Self> {
        let (previous, latest) = primary.candidates()?;
        let (prior, anchor) = independent.candidates()?;
        let current = Snapshot::decode(&latest, pins, own)?;
        let before = previous
            .as_ref()
            .map(|s| Snapshot::decode(s, pins, own))
            .transpose()?;
        if let (Some(slot), Some(old)) = (&previous, &before) {
            if slot.digest != &current.previous
                || !transition(&old.state, &current.state, current.restore)
            {
                return Err(Error::Rollback);
            }
            if !old.state.halted
                && let Some((body, raw)) = &old.state.intent
            {
                let reply = CosignResponse::parse(raw.as_slice())?;
                if current.state.halted != body.verify_reply(own, reply).is_ok() {
                    return Err(Error::Rollback);
                }
            }
        }

        // The independent file either attests the current primary, or its
        // immediate predecessor if a write was interrupted between syncs.
        // Check both independent slots before overwriting either of them.
        let repair = anchor.generation != latest.generation;
        let (attested, predecessor) = if repair {
            (
                previous.as_ref().ok_or(Error::Rollback)?,
                before.as_ref().ok_or(Error::Rollback)?.previous,
            )
        } else {
            // An incomplete independent slot implies that the corresponding
            // primary write already succeeded. Do not accept a missing primary.
            if prior.is_none() && (latest.generation != 0 || !independent.unused_second_slot()) {
                return Err(Error::Rollback);
            }
            (&latest, current.previous)
        };
        if anchor.generation != attested.generation
            || anchor.payload != attested.digest
            || prior.as_ref().is_some_and(|p| p.payload != predecessor)
        {
            return Err(Error::Rollback);
        }
        let generation = latest.generation;
        let digest = *latest.digest;
        let mut store = Self {
            primary,
            independent,
            state: current.state,
            generation,
            digest,
            scratch: Vec::new(),
            failed: false,
        };
        if repair {
            let (_, file) = store.files(true)?;
            store.independent.write(file, generation, &digest)?;
        }
        Ok(store)
    }

    pub(super) fn record(&self) -> &Record {
        &self.state
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn check(&mut self) -> Result<()> {
        self.files(false).map(drop)
    }

    fn files(&mut self, write: bool) -> Result<(File, File)> {
        if self.failed {
            return Err(Error::WitnessStopped);
        }
        self.failed = true;
        let primary = self.primary.check(&mut self.scratch, write)?;
        let independent = self.independent.check(&mut self.scratch, write)?;
        self.failed = false;
        Ok((primary, independent))
    }

    pub(super) fn commit(&mut self, next: Record) -> Result<()> {
        self.save(next, false)
    }

    /// Only the operator recovery path supplies an independently confirmed
    /// and verified replacement for the entire halted record.
    pub(super) fn restore(&mut self, confirmed: Record) -> Result<()> {
        self.save(confirmed, true)
    }

    fn save(&mut self, next: Record, restore: bool) -> Result<()> {
        if !transition(&self.state, &next, restore) {
            return Err(Error::Stale);
        }
        let generation = self.generation.checked_add(1).ok_or(Error::Corrupt)?;
        let (primary, independent) = self.files(true)?;
        let data = payload(&self.digest, &next, restore);
        // After an uncertain write even a cache hit requires reopen.
        self.failed = true;
        let digest = self.primary.write(primary, generation, &data)?;
        self.independent.write(independent, generation, &digest)?;
        self.state = next;
        self.generation = generation;
        self.digest = digest;
        self.failed = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
