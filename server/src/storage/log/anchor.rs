//! The independent file is outside the log database's restore domain.
//! Each transaction names the exact slot it supersedes. Do not acknowledge
//! the transaction, sign or release a new snapshot until both syncs succeed.

use super::super::{Role, binding};
use crate::{
    Error, Result,
    slots::{Role as SlotRole, Slot, Slots},
};
use actual_trash_keys::{Identity, certificate::Pins, tlog::Hash};
use redb::{ReadTransaction, ReadableTable, TableDefinition, WriteTransaction};
use std::path::Path;
use verified_garbage::hashes::sha512::Sha512;

// Generation, previous independent slot digest, digest of authoritative state.
const HEAD: TableDefinition<u8, (u64, &Hash, &Hash)> = TableDefinition::new("log_anchor");

fn pins_binding(pins: &Pins<'_>) -> [Hash; 2] {
    let mut hash = Sha512::default();
    hash.update(b"ATLA\x01");
    hash.update(&binding(Role::Log, pins));
    [*Identity::from(pins.log()).as_bytes(), hash.finalize()]
}

fn previous(slot: &Slot<'_>) -> Result<Hash> {
    if slot.payload.len() != 2 * size_of::<Hash>() {
        return Err(Error::Corrupt);
    }
    let digest = *slot.payload.first_chunk().unwrap();
    if slot.generation == 0 && digest != [0; 64] {
        return Err(Error::Rollback);
    }
    Ok(digest)
}

pub(super) struct Anchor {
    slots: Slots,
    scratch: Vec<u8>,
    failed: bool,
}

impl Anchor {
    pub(super) fn create(
        path: &Path,
        pins: &Pins<'_>,
        tx: WriteTransaction,
        digest: Hash,
    ) -> Result<Self> {
        if tx.open_table(HEAD)?.get(0)?.is_some() {
            return Err(Error::Rollback);
        }
        // Fill both slots at genesis. Otherwise a zeroed first update could
        // be mistaken for the unused slot next to a restored genesis.
        let mut slots = Slots::open(
            path,
            SlotRole::Record,
            pins_binding(pins),
            Some([[0; 64], digest].as_flattened()),
        )?;
        let parent = *slots.candidates()?.1.digest;
        tx.open_table(HEAD)?.insert(0, (1, &parent, &digest))?;
        let mut scratch = Vec::new();
        let file = slots.check(&mut scratch, true)?;
        tx.commit()?;
        slots.write(file, 1, [parent, digest].as_flattened())?;
        Ok(Self {
            slots,
            scratch,
            failed: false,
        })
    }

    /// The caller has already verified the log and recomputed its digest.
    pub(super) fn open(
        path: &Path,
        pins: &Pins<'_>,
        db: &ReadTransaction,
        digest: Hash,
    ) -> Result<Self> {
        Self::load(path, pins, db, digest, true)
    }

    /// Offline audit requires both stores to agree without any repair.
    pub(super) fn audit(
        path: &Path,
        pins: &Pins<'_>,
        db: &ReadTransaction,
        digest: Hash,
    ) -> Result<()> {
        Self::load(path, pins, db, digest, false).map(drop)
    }

    fn load(
        path: &Path,
        pins: &Pins<'_>,
        db: &ReadTransaction,
        digest: Hash,
        repair: bool,
    ) -> Result<Self> {
        let table = db.open_table(HEAD)?;
        let head = table.get(0)?.ok_or(Error::Rollback)?;
        let (generation, parent, state) = head.value();
        if generation == 0 || *state != digest {
            return Err(Error::Rollback);
        }
        let mut slots = Slots::open(path, SlotRole::Record, pins_binding(pins), None)?;
        let (prior, latest) = slots.candidates()?;
        let predecessor = previous(&latest)?;
        if let Some(slot) = &prior {
            previous(slot)?;
            if predecessor != *slot.digest {
                return Err(Error::Rollback);
            }
        }
        let payload = [*parent, digest];
        let mut scratch = Vec::new();
        if latest.generation == generation {
            // A torn independent write follows a committed database advance.
            // Without that advance a restored database might be too old.
            if latest.payload != payload.as_flattened() || prior.is_none() {
                return Err(Error::Rollback);
            }
        } else {
            if !repair
                || latest.generation.checked_add(1) != Some(generation)
                || latest.digest != parent
            {
                return Err(Error::Rollback);
            }
            let file = slots.check(&mut scratch, true)?;
            slots.write(file, generation, payload.as_flattened())?;
        }
        Ok(Self {
            slots,
            scratch,
            failed: false,
        })
    }

    pub(super) fn check(&mut self) -> Result<()> {
        if self.failed {
            return Err(Error::Rollback);
        }
        self.failed = true;
        self.slots.check(&mut self.scratch, false)?;
        self.failed = false;
        Ok(())
    }

    pub(super) fn commit(&mut self, tx: WriteTransaction, digest: Hash) -> Result<()> {
        if self.failed {
            return Err(Error::Rollback);
        }
        self.failed = true;
        let file = self.slots.check(&mut self.scratch, true)?;
        let (_, current) = self.slots.candidates()?;
        let generation = current.generation.checked_add(1).ok_or(Error::Corrupt)?;
        let payload = [*current.digest, digest];
        {
            let mut table = tx.open_table(HEAD)?;
            let row = table
                .insert(0, (generation, current.digest, &digest))?
                .ok_or(Error::Rollback)?;
            let (old, parent, state) = row.value();
            if old != current.generation || [*parent, *state].as_flattened() != current.payload {
                return Err(Error::Rollback);
            }
        }
        tx.commit()?;
        self.slots.write(file, generation, payload.as_flattened())?;
        self.failed = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
