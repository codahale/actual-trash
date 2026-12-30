use crate::{
    Error, Result,
    slots::{Role, Slot, Slots},
};
use actual_trash_keys::{
    Identity, VerifyingKey87,
    checkpoint::{CheckpointBody, CosignResponse, SIGNED_SIZE, Signature, WITNESS_RENEWAL},
    tlog::Hash,
    witness::{CosignRequest, Decision, LAST_SIGNED_SIZE, Signing, WitnessState},
};
use axum::body::Bytes;
use std::{
    fs::File,
    path::Path,
    sync::{Mutex, MutexGuard},
};

/// One writer for a pinned log. Share the store across requests. The independent
/// record must remain outside the primary file's backup and restore domain.
pub struct WitnessStore {
    log: VerifyingKey87,
    writer: Mutex<WitnessState>,
    store: Mutex<Store>,
}

struct Store {
    primary: Slots,
    record: Slots,
    current: Record,
    last: Option<Bytes>,
    scratch: Vec<u8>,
    failed: bool,
}

struct CheckedFiles {
    primary: File,
    record: File,
}

#[derive(PartialEq, Eq)]
struct Record {
    generation: u64,
    body: CheckpointBody,
    digest: Hash,
}

impl Record {
    const SIZE: usize = CheckpointBody::SIZE + size_of::<Hash>();

    fn decode(slot: &Slot<'_>) -> Result<Self> {
        let (body, digest) = slot.payload.split_last_chunk().ok_or(Error::Corrupt)?;
        let body = CheckpointBody::parse(body).map_err(|_| Error::Corrupt)?;
        if slot.generation == 0 && body.tree_size() != 0 {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            generation: slot.generation,
            body,
            digest: *digest,
        })
    }

    fn encode(&self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        bytes[..CheckpointBody::SIZE].copy_from_slice(self.body.as_bytes());
        bytes[CheckpointBody::SIZE..].copy_from_slice(&self.digest);
        bytes
    }
}

struct Snapshot {
    record: Record,
    previous: Hash,
    state: WitnessState,
}

// The predecessor digest binds a potential unfinished commit to the exact
// primary slot attested by the independent record, even at equal tree sizes.
fn payload(
    previous: &Hash,
    body: &CheckpointBody,
    log_sig: Option<&Signature>,
    last: Option<&[u8]>,
) -> Vec<u8> {
    let mut data =
        Vec::with_capacity(size_of::<Hash>() + SIGNED_SIZE + last.map_or(0, <[u8]>::len));
    data.extend_from_slice(previous);
    data.extend_from_slice(body.as_bytes());
    if let Some(sig) = log_sig {
        data.extend_from_slice(sig);
    }
    if let Some(response) = last {
        data.extend_from_slice(response);
    }
    data
}

impl Snapshot {
    fn decode(slot: &Slot<'_>, log: &VerifyingKey87, key: &VerifyingKey87) -> Result<Self> {
        let (previous, data) = slot
            .payload
            .split_first_chunk::<64>()
            .ok_or(Error::Corrupt)?;
        let (body, rest) = data
            .split_first_chunk::<{ CheckpointBody::SIZE }>()
            .ok_or(Error::Corrupt)?;
        let body = CheckpointBody::parse(body).map_err(|_| Error::Corrupt)?;
        let last = if slot.generation == 0 {
            if *previous != [0; 64] || body.tree_size() != 0 || !rest.is_empty() {
                return Err(Error::Corrupt);
            }
            None
        } else {
            let (sig, response) = rest
                .split_first_chunk::<{ VerifyingKey87::SIGNATURE_SIZE }>()
                .ok_or(Error::Corrupt)?;
            body.signing_request(log)
                .and_then(|r| r.finish(sig))
                .map_err(|_| Error::Corrupt)?;
            let last = (!response.is_empty()).then_some(response);
            if body.tree_size() == 0 && last.is_none()
                || response.starts_with(body.as_bytes())
                    && !response.starts_with(&data[..SIGNED_SIZE])
            {
                return Err(Error::Corrupt);
            }
            last
        };
        let state = WitnessState::restore(log, key, body, last).map_err(|_| Error::Corrupt)?;
        Ok(Self {
            record: Record {
                generation: slot.generation,
                body,
                digest: *slot.digest,
            },
            previous: *previous,
            state,
        })
    }

    fn signed(&self) -> bool {
        self.state
            .last_signed()
            .is_some_and(|r| r.starts_with(self.record.body.as_bytes()))
    }

    fn follows(&self, old: &Record) -> bool {
        if self.previous != old.digest || self.record.body.log_id() != old.body.log_id() {
            return false;
        }
        if self.signed() {
            return self.record.body == old.body;
        }
        // An advance carries the last signed response forward. Even if the
        // old primary is gone, its record cannot be behind or contradict it.
        self.record.body.tree_size() > old.body.tree_size()
            && self.state.last_signed().is_none_or(|response| {
                CheckpointBody::parse(&response[..CheckpointBody::SIZE]).is_ok_and(|signed| {
                    old.body == signed || old.body.tree_size() > signed.tree_size()
                })
            })
    }
}

impl Store {
    fn recover(
        primary: Slots,
        independent: Slots,
        log: &VerifyingKey87,
        key: &VerifyingKey87,
    ) -> Result<(Self, WitnessState)> {
        let (previous, latest) = primary.candidates()?;
        let (prior_record, anchor) = independent.candidates()?;
        let current = Snapshot::decode(&latest, log, key)?;
        let previous = previous
            .as_ref()
            .map(|s| Snapshot::decode(s, log, key))
            .transpose()?;
        let anchor = Record::decode(&anchor)?;
        let prior_record = prior_record.as_ref().map(Record::decode).transpose()?;
        if let Some(old) = &previous {
            let valid_transition = if current.signed() {
                old.state.last_timestamp().is_none_or(|then| {
                    let now = current.state.last_timestamp().unwrap();
                    now >= then && (!old.signed() || now - then >= WITNESS_RENEWAL)
                })
            } else {
                current.state.last_signed() == old.state.last_signed()
            };
            if !current.follows(&old.record) || !valid_transition {
                return Err(Error::Rollback);
            }
        }

        // Check every intact record against the primary it attests or its
        // successor's link, including the record a repair would overwrite.
        let repair = current.record != anchor;
        let attested = if repair {
            previous
                .as_ref()
                .filter(|old| old.record == anchor)
                .ok_or(Error::Rollback)?
        } else {
            // At most one slot can be torn. At genesis we cannot have even
            // started writing the second record without a valid new primary.
            if previous.is_none()
                && prior_record.is_none()
                && (current.record.generation != 0 || !independent.unused_second_slot())
            {
                return Err(Error::Rollback);
            }
            &current
        };
        if let Some(prior) = prior_record
            && (!attested.follows(&prior)
                || (!repair && previous.as_ref().is_some_and(|old| old.record != prior)))
        {
            return Err(Error::Rollback);
        }

        let mut store = Self {
            primary,
            record: independent,
            current: current.record,
            last: current
                .state
                .last_signed()
                .map(|r| Bytes::copy_from_slice(r)),
            scratch: Vec::new(),
            failed: false,
        };
        if repair {
            // Both files were synchronized on open. Finish only this successor.
            let files = store.check(true)?;
            store.record.write(
                files.record,
                store.current.generation,
                &store.current.encode(),
            )?;
        }
        Ok((store, current.state))
    }

    fn check(&mut self, write: bool) -> Result<CheckedFiles> {
        if self.failed {
            return Err(Error::WitnessStopped);
        }
        self.failed = true;
        let primary = self.primary.check(&mut self.scratch, write)?;
        let record = self.record.check(&mut self.scratch, write)?;
        self.failed = false;
        Ok(CheckedFiles { primary, record })
    }

    // Reserve room for the signed response before advancing or invoking the signer.
    fn require_generations(&self, count: u64) -> Result<()> {
        self.current
            .generation
            .checked_add(count)
            .ok_or(Error::Corrupt)?;
        Ok(())
    }

    // Both locks are held from the integrity check through both flushes.
    // A failed write permanently stops this owner.
    fn commit(
        &mut self,
        files: CheckedFiles,
        expected: &CheckpointBody,
        next: &CheckpointBody,
        log_sig: &Signature,
        response: Option<&[u8; LAST_SIGNED_SIZE]>,
    ) -> Result<()> {
        if self.current.body != *expected {
            return Err(Error::Stale);
        }
        let generation = self.current.generation + 1;
        let data = payload(
            &self.current.digest,
            next,
            Some(log_sig),
            response.map(|r| r.as_slice()).or(self.last.as_deref()),
        );
        self.failed = true;
        let digest = self.primary.write(files.primary, generation, &data)?;
        let record = Record {
            generation,
            body: *next,
            digest,
        };
        self.record
            .write(files.record, generation, &record.encode())?;
        self.current = record;
        if let Some(bytes) = response {
            self.last = Some(Bytes::copy_from_slice(bytes));
        }
        self.failed = false;
        Ok(())
    }
}

impl WitnessStore {
    /// Provision both files for a previously unused witness and log pair.
    pub fn create(
        path: impl AsRef<Path>,
        record: impl AsRef<Path>,
        log: &VerifyingKey87,
        key: &VerifyingKey87,
    ) -> Result<Self> {
        Self::load(path.as_ref(), record.as_ref(), log, key, true)
    }

    /// Acquire exclusive ownership and reconcile the two durable snapshots.
    pub fn open(
        path: impl AsRef<Path>,
        record: impl AsRef<Path>,
        log: &VerifyingKey87,
        key: &VerifyingKey87,
    ) -> Result<Self> {
        Self::load(path.as_ref(), record.as_ref(), log, key, false)
    }

    fn load(
        path: &Path,
        independent: &Path,
        log: &VerifyingKey87,
        key: &VerifyingKey87,
        create: bool,
    ) -> Result<Self> {
        if log == key || path == independent {
            return Err(Error::Configuration);
        }
        let binding = [
            *Identity::from(log).as_bytes(),
            *Identity::from(key).as_bytes(),
        ];
        if create && independent.try_exists()? {
            return Err(Error::Configuration);
        }
        let genesis = create.then(|| WitnessState::genesis(log, key).last_body());
        let init = genesis.map(|body| payload(&[0; 64], &body, None, None));
        let primary = Slots::open(path, Role::Primary, binding, init.as_deref())?;
        let init = if let Some(body) = genesis {
            let record = Record {
                generation: 0,
                body,
                digest: *primary.candidates()?.1.digest,
            };
            Some(record.encode())
        } else {
            None
        };
        let independent = Slots::open(
            independent,
            Role::Record,
            binding,
            init.as_ref().map(|r| r.as_slice()),
        )?;
        let (store, state) = Store::recover(primary, independent, log, key)?;
        Ok(Self {
            log: log.clone(),
            writer: Mutex::new(state),
            store: Mutex::new(store),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Store>> {
        self.store.lock().map_err(|_| Error::WitnessStopped)
    }

    /// The durable body may be ahead of the last completed response.
    pub fn state(&self) -> Result<(CheckpointBody, Option<Bytes>)> {
        let mut store = self.lock()?;
        store.check(false)?;
        Ok((store.current.body, store.last.clone()))
    }

    /// Inspect the last durable signing record.
    pub fn last_signed(&self) -> Result<Option<Bytes>> {
        Ok(self.state()?.1)
    }

    /// Verify before taking the per-log writer lock. Do not reenter cosign
    /// from the signer. Sample the clock under lock after any durable advance.
    pub fn cosign(
        &self,
        raw: &[u8],
        clock: impl FnOnce() -> Option<u64>,
        sign: impl FnOnce(&[u8], &[u8]) -> Option<Signature>,
    ) -> Result<[u8; CosignResponse::SIZE]> {
        self.cosign_request(CosignRequest::parse(raw)?, clock, sign)
    }

    pub(crate) fn cosign_request(
        &self,
        request: CosignRequest<'_>,
        clock: impl FnOnce() -> Option<u64>,
        sign: impl FnOnce(&[u8], &[u8]) -> Option<Signature>,
    ) -> Result<[u8; CosignResponse::SIZE]> {
        let request = request.verify(&self.log)?;
        let log_sig = request.signed().signature();
        let mut state = self.writer.lock().map_err(|_| Error::WitnessStopped)?;
        let decision = state.plan(request);
        let (signing, generation) = {
            let mut store = self.lock()?;
            let files = store.check(matches!(decision, Ok(Decision::Advance(_))))?;
            let committed = match decision? {
                Decision::Current(current) => current,
                Decision::Advance(advance) => {
                    store.require_generations(2)?;
                    crate::persist(|saved| {
                        advance
                            .commit(|old, new| saved(store.commit(files, old, new, log_sig, None)))
                    })?
                }
            };
            let signing = match committed.at(clock())? {
                Signing::Cached(reply) => return Ok(*reply.as_bytes()),
                Signing::Request(signing) => signing,
            };
            store.require_generations(1)?;
            (signing, store.current.generation)
        };
        let sig = sign(signing.message(), signing.context()).ok_or(Error::Signing)?;
        let mut store = self.lock()?;
        let files = store.check(true)?;
        if store.current.generation != generation {
            return Err(Error::Stale);
        }
        let reply = crate::persist(|saved| {
            signing.finish(&sig, |body, bytes| {
                saved(store.commit(files, body, body, log_sig, Some(bytes)))
            })
        })?;
        Ok(*reply.as_bytes())
    }
}

#[cfg(test)]
mod tests;
