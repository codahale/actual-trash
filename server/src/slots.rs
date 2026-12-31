//! Two fixed-size slots, one outstanding write. Integers are big endian.
//! Each slot holds magic/version, role, payload length, generation, a pair
//! of binding hashes, payload, zero padding and SHA-512 of all preceding bytes.
//! A torn slot is usable as free space only after checking the other file.

use crate::{Error, Ownership, Result, sync_parent};
use actual_trash_keys::{Identity, tlog::Hash};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use verified_garbage::hashes::sha512::Sha512;

const MAGIC: &[u8; 5] = b"ATWS\x01";
const HEADER: usize = 16 + 2 * Identity::SIZE;
const DIGEST: usize = size_of::<Hash>();

#[derive(Clone, Copy)]
pub(super) enum Role {
    Primary = 1,
    Record = 2,
    Validator = 3,
}

impl Role {
    pub(super) const fn size(self) -> usize {
        match self {
            Self::Primary => 16384,
            Self::Record => 4096,
            // The witness may need to finish checking its own signature
            // on a second body before it can sign again.
            Self::Validator => 24576,
        }
    }
}

pub(super) struct Slot<'a> {
    pub generation: u64,
    pub digest: &'a Hash,
    pub payload: &'a [u8],
}

pub(super) struct Slots {
    path: PathBuf,
    _owner: Ownership,
    role: Role,
    binding: [Hash; 2],
    image: Vec<u8>,
    #[cfg(test)]
    pub sync: fn(&File, u64) -> std::io::Result<()>,
}

impl Slots {
    pub fn open(path: &Path, role: Role, binding: [Hash; 2], init: Option<&[u8]>) -> Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(init.is_some())
            .open(path)?;
        let path = path.canonicalize()?;
        // Lock both names so two primary paths cannot share one record.
        let owner = Ownership::acquire(&path)?;
        let mut slots = Self {
            path,
            _owner: owner,
            role,
            binding,
            image: vec![0; role.size() * 2],
            #[cfg(test)]
            sync: |file, _| file.sync_all(),
        };
        if let Some(payload) = init {
            let first = slots.encode(0, payload)?;
            slots.image[..role.size()].copy_from_slice(&first);
            file.write_all(&slots.image)?;
        } else {
            if file.metadata()?.len() != slots.image.len() as u64 {
                return Err(Error::Schema);
            }
            file.read_exact(&mut slots.image)?;
        }
        // A complete write might have survived process exit only in the
        // page cache. Reestablish durability before using it for recovery.
        file.sync_all()?;
        sync_parent(slots.path.parent().ok_or(Error::Configuration)?)?;
        Ok(slots)
    }

    pub fn unused_second_slot(&self) -> bool {
        self.image[self.role.size()..].iter().all(|&b| b == 0)
    }

    fn encode(&self, generation: u64, payload: &[u8]) -> Result<Vec<u8>> {
        let mut slot = vec![0; self.role.size()];
        let (data, digest) = slot.split_at_mut(self.role.size() - DIGEST);
        if payload.len() > data.len() - HEADER {
            return Err(Error::Corrupt);
        }
        data[..5].copy_from_slice(MAGIC);
        data[5] = self.role as u8;
        data[6..8].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        data[8..16].copy_from_slice(&generation.to_be_bytes());
        data[16..HEADER].copy_from_slice(self.binding.as_flattened());
        data[HEADER..HEADER + payload.len()].copy_from_slice(payload);
        digest.copy_from_slice(&Sha512::digest(data));
        Ok(slot)
    }

    fn decode<'a>(&self, index: usize, bytes: &'a [u8]) -> Result<Option<Slot<'a>>> {
        let (data, digest) = bytes.split_last_chunk::<DIGEST>().ok_or(Error::Corrupt)?;
        if Sha512::digest(data) != *digest {
            return Ok(None);
        }
        if !data.starts_with(MAGIC) {
            return Err(Error::Schema);
        }
        if data[5] != self.role as u8 || data[16..HEADER] != *self.binding.as_flattened() {
            return Err(Error::Configuration);
        }
        let generation = u64::from_be_bytes(data[8..16].try_into().unwrap());
        let len = usize::from(u16::from_be_bytes(data[6..8].try_into().unwrap()));
        let (payload, padding) = data[HEADER..].split_at_checked(len).ok_or(Error::Corrupt)?;
        if generation as usize & 1 != index || padding.iter().any(|&b| b != 0) {
            return Err(Error::Corrupt);
        }
        Ok(Some(Slot {
            generation,
            digest,
            payload,
        }))
    }

    /// Ordered, intact candidates. The caller must reconcile both files
    /// before accepting even the newest candidate.
    pub fn candidates(&self) -> Result<(Option<Slot<'_>>, Slot<'_>)> {
        let (a, b) = self.image.split_at(self.role.size());
        match (self.decode(0, a)?, self.decode(1, b)?) {
            (None, None) => Err(Error::Corrupt),
            (Some(s), None) | (None, Some(s)) => Ok((None, s)),
            (Some(a), Some(b)) => {
                if a.generation.abs_diff(b.generation) != 1 {
                    return Err(Error::Rollback);
                }
                Ok(if a.generation < b.generation {
                    (Some(a), b)
                } else {
                    (Some(b), a)
                })
            }
        }
    }

    // Compare the exact bytes validated at startup or written by this owner.
    // Reopen by name to detect a missing or replaced file as well.
    pub fn check(&self, scratch: &mut Vec<u8>, write: bool) -> Result<File> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(write)
            .open(&self.path)?;
        if file.metadata()?.len() != self.image.len() as u64 {
            return Err(Error::Corrupt);
        }
        if scratch.len() < self.image.len() {
            scratch.resize(self.image.len(), 0);
        }
        let bytes = &mut scratch[..self.image.len()];
        file.read_exact(bytes)?;
        if bytes != self.image {
            return Err(Error::Stale);
        }
        Ok(file)
    }

    pub fn write(&mut self, mut file: File, generation: u64, payload: &[u8]) -> Result<Hash> {
        let slot = self.encode(generation, payload)?;
        let offset = (generation as usize & 1) * self.role.size();
        file.seek(SeekFrom::Start(offset as u64))?;
        file.write_all(&slot)?;
        #[cfg(test)]
        (self.sync)(&file, generation)?;
        #[cfg(not(test))]
        file.sync_all()?;
        self.image[offset..offset + slot.len()].copy_from_slice(&slot);
        Ok(*slot.last_chunk().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_interrupted_overwrite_preserves_the_current_slot() {
        let dir = tempfile::tempdir().unwrap();
        for role in [Role::Primary, Role::Record, Role::Validator] {
            let mut slots = Slots::open(
                &dir.path().join((role as u8).to_string()),
                role,
                [[1; 64]; 2],
                Some(b"genesis"),
            )
            .unwrap();
            let size = role.size();
            let old = slots.encode(0, b"genesis").unwrap();
            let current = slots.encode(1, b"current").unwrap();
            let next = slots.encode(2, &vec![7; size - HEADER - DIGEST]).unwrap();
            slots.image[size..].copy_from_slice(&current);
            for cut in 0..=size {
                slots.image[..cut].copy_from_slice(&next[..cut]);
                let (_, latest) = slots.candidates().unwrap();
                assert_eq!(
                    latest.generation,
                    if slots.image[..size] == next { 2 } else { 1 }
                );
            }
            for i in [0, 5, 6, 8, 16, HEADER, size - DIGEST - 1, size - 1] {
                slots.image[i] ^= 1;
                assert_eq!(slots.candidates().unwrap().1.generation, 1);
                slots.image[i] ^= 1;
            }
            slots.image[..size].copy_from_slice(&old);
            assert_eq!(slots.candidates().unwrap().1.generation, 1);
        }
    }

    #[test]
    fn valid_checksums_do_not_excuse_invalid_slots() {
        let dir = tempfile::tempdir().unwrap();
        let mut slots = Slots::open(
            &dir.path().join("file"),
            Role::Record,
            [[1; 64]; 2],
            Some(b"first"),
        )
        .unwrap();
        let size = slots.role.size();
        for i in [0, 4, 5, 6, 15, 16, 80, size - DIGEST - 1] {
            let mut bad = slots.encode(1, b"second").unwrap();
            bad[i] ^= 128;
            let (data, hash) = bad.split_at_mut(size - DIGEST);
            hash.copy_from_slice(&Sha512::digest(data));
            slots.image[size..].copy_from_slice(&bad);
            assert!(slots.candidates().is_err());
        }
        let gap = slots.encode(3, b"gap").unwrap();
        slots.image[size..].copy_from_slice(&gap);
        assert!(matches!(slots.candidates(), Err(Error::Rollback)));
    }
}
