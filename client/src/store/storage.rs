//! The profile is the commit record. Never overwrite a referenced view or
//! retire a profile before its successor is durable. All callers coordinate
//! on profile.0, even while it is empty.
use super::{
    Deployment, Error, Result,
    local::Records,
    profile::Profile,
    view::{self, View},
};
use actual_trash_keys::{
    DecapsulationKey1024, Identity,
    client::{Client, Pending, Snapshot, Update},
    tlog::Hash,
};
use std::{
    fs::{DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use verified_garbage::hashes::sha512::Sha512;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"ATCP";
const VERSION: u8 = 1;
const PLAINTEXT: u8 = 0;
const HEADER: usize = 4 + 1 + 1 + 16 + 8 + 8;
const DIGEST: usize = size_of::<Hash>();
const PROFILES: [&str; 2] = ["profile.0", "profile.1"];
const VIEWS: [&str; 2] = ["view.0", "view.1"];

#[derive(Clone, Copy, PartialEq)]
struct Stamp {
    id: [u8; 16],
    generation: u64,
    digest: Hash,
}

impl Stamp {
    fn slot(&self) -> usize {
        (self.generation & 1) as usize
    }
}

struct Candidate {
    stamp: Stamp,
    bytes: Zeroizing<Vec<u8>>,
}

impl Candidate {
    fn read(file: &mut File, slot: usize) -> Result<Option<Self>> {
        let length = file.metadata()?.len();
        if length < (HEADER + DIGEST) as u64 {
            return Ok(None);
        }
        let mut header = [0; HEADER];
        file.read_exact(&mut header)?;
        let size = u64::from_be_bytes(header[HEADER - 8..].try_into().unwrap());
        if size != length - (HEADER + DIGEST) as u64 {
            return Ok(None);
        }
        let n = usize::try_from(size).map_err(|_| Error::Corrupt)?;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(n).map_err(|_| Error::Corrupt)?;
        bytes.resize(n, 0);
        file.read_exact(&mut bytes)?;
        let mut digest = [0; DIGEST];
        file.read_exact(&mut digest)?;
        if digest != checksum(&header, &bytes) {
            return Ok(None);
        }
        // A complete but unsupported envelope must never cause a downgrade.
        if &header[..4] != MAGIC || header[4] != VERSION || header[5] != PLAINTEXT {
            return Err(Error::Schema);
        }
        let stamp = Stamp {
            id: header[6..22].try_into().unwrap(),
            generation: u64::from_be_bytes(header[22..30].try_into().unwrap()),
            digest,
        };
        if stamp.slot() != slot {
            return Err(Error::Corrupt);
        }
        Ok(Some(Self { stamp, bytes }))
    }
}

fn checksum(header: &[u8], payload: &[u8]) -> Hash {
    let mut hash = Sha512::default();
    hash.update(header);
    hash.update(payload);
    hash.finalize()
}

fn write_profile(
    file: &mut File,
    id: [u8; 16],
    generation: u64,
    payload: &[u8],
) -> io::Result<Stamp> {
    let mut header = [0; HEADER];
    header[..4].copy_from_slice(MAGIC);
    header[4] = VERSION;
    header[5] = PLAINTEXT;
    header[6..22].copy_from_slice(&id);
    header[22..30].copy_from_slice(&generation.to_be_bytes());
    header[30..].copy_from_slice(&(payload.len() as u64).to_be_bytes());
    let digest = checksum(&header, payload);
    file.write_all(&header)?;
    file.write_all(payload)?;
    file.write_all(&digest)?;
    Ok(Stamp {
        id,
        generation,
        digest,
    })
}

struct Locked([File; 2]);

impl Drop for Locked {
    fn drop(&mut self) {
        let _ = self.0[0].unlock();
    }
}

fn create_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

// The directory is private. Reject accidental links before opening a slot,
// particularly before truncating a file that might alias a live slot.
fn check_file(path: &Path) -> Result<()> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() {
        return Err(Error::Corrupt);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

fn open_file(path: &Path, write: bool) -> Result<File> {
    check_file(path)?;
    Ok(OpenOptions::new().read(true).write(write).open(path)?)
}

impl Locked {
    fn acquire(path: &Path, write: bool) -> Result<Self> {
        let first = open_file(&path.join(PROFILES[0]), write)?;
        if write {
            first.lock()?;
        } else {
            first.lock_shared()?;
        }
        let second = open_file(&path.join(PROFILES[1]), write)?;
        Ok(Self([first, second]))
    }

    fn dirty(&self) -> Result<bool> {
        Ok(self.0[0].metadata()?.len() != 0 && self.0[1].metadata()?.len() != 0)
    }

    fn current(&mut self) -> Result<Candidate> {
        let a = Candidate::read(&mut self.0[0], 0)?;
        let b = Candidate::read(&mut self.0[1], 1)?;
        match (a, b) {
            (Some(a), Some(b)) => {
                if a.stamp.id != b.stamp.id || a.stamp.generation.abs_diff(b.stamp.generation) != 1
                {
                    return Err(Error::Corrupt);
                }
                Ok(if a.stamp.generation > b.stamp.generation {
                    a
                } else {
                    b
                })
            }
            (Some(c), None) | (None, Some(c)) => Ok(c),
            _ => Err(Error::Corrupt),
        }
    }
}

fn sync_dir(path: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.write(true).custom_flags(0x0200_0000); // FILE_FLAG_BACKUP_SEMANTICS
    }
    options.open(path)?.sync_all()
}

pub(super) struct Storage {
    path: PathBuf,
    binding: Hash,
    stamp: Option<Stamp>,
    view: View,
    pub profile: Profile,
    #[cfg(test)]
    pub sync: fn(&File, u8) -> io::Result<()>,
}

impl Storage {
    fn new(path: PathBuf, binding: Hash, stamp: Stamp, view: View, profile: Profile) -> Self {
        Self {
            path,
            binding,
            stamp: Some(stamp),
            view,
            profile,
            #[cfg(test)]
            sync: |f, _| f.sync_all(),
        }
    }

    pub fn create(path: &Path, binding: &[u8]) -> Result<Self> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| Error::Randomness)?;
        let builder = &mut DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                Error::AlreadyExists
            } else {
                Error::Io(e)
            }
        })?;
        let path = path.canonicalize()?;
        let mut first = create_file(&path.join(PROFILES[0]))?;
        first.lock()?;
        create_file(&path.join(PROFILES[1]))?.sync_all()?;
        let mut data = create_file(&path.join(VIEWS[0]))?;
        create_file(&path.join(VIEWS[1]))?.sync_all()?;
        let view = view::write(&mut data, &id, 0, &Snapshot::default(), None)?;
        data.sync_all()?;
        let binding = Sha512::digest(binding);
        let profile = Profile::default();
        let stamp = write_profile(&mut first, id, 0, &profile.encode(&binding, view))?;
        first.sync_all()?;
        sync_dir(&path)?;
        sync_dir(path.parent().ok_or(Error::Configuration)?)?;
        first.unlock()?;
        Ok(Self::new(path, binding, stamp, view, profile))
    }

    pub fn open<'a>(
        path: &Path,
        deployment: &Deployment<'a>,
    ) -> Result<(Self, Client<'a>, Records)> {
        let policy = deployment.policy()?;
        let binding = Sha512::digest(&deployment.binding()?);
        if !path.try_exists()? {
            return Err(Error::Uninitialized);
        }
        if !path.is_dir() {
            return Err(Error::Schema);
        }
        let path = path.canonicalize()?;
        let mut files = Locked::acquire(&path, false)?;
        if files.dirty()? {
            // Never upgrade a shared lock. Re-read everything under exclusive ownership.
            drop(files);
            files = Locked::acquire(&path, true)?;
        }
        let current = files.current()?;
        let stamp = current.stamp;
        let (profile, view) = Profile::decode(&current.bytes, &binding, stamp.generation)?;
        drop(current);
        let mut data = open_file(&path.join(VIEWS[view.slot()]), false)?;
        check_file(&path.join(VIEWS[1 - view.slot()]))?;
        let mut snapshot = view::read(&mut data, &stamp.id, view)?;
        profile.restore(&mut snapshot, policy.threshold())?;
        let client =
            Client::restore(deployment.log.0, policy, snapshot).map_err(|_| Error::Corrupt)?;
        let records = profile.load(&client)?;
        if files.dirty()? {
            // The complete successor may only have reached the page cache.
            // No cleanup until its profile, view and local records all validate.
            files.0[stamp.slot()].sync_all()?;
            let other = &files.0[1 - stamp.slot()];
            other.set_len(0)?;
            other.sync_all()?;
        }
        Ok((
            Self::new(path, binding, stamp, view, profile),
            client,
            records,
        ))
    }

    fn locked(&self, write: bool) -> Result<Locked> {
        let stamp = self.stamp.ok_or(Error::Stale)?;
        let mut files = Locked::acquire(&self.path, write)?;
        let slot = stamp.slot();
        if files.0[1 - slot].metadata()?.len() != 0 {
            return Err(Error::Stale);
        }
        let current = Candidate::read(&mut files.0[slot], slot)?.ok_or(Error::Corrupt)?;
        if current.stamp != stamp {
            return Err(Error::Stale);
        }
        Ok(files)
    }

    pub fn check(&self) -> Result<()> {
        self.locked(false)?;
        Ok(())
    }

    pub fn write<T>(&mut self, change: impl FnOnce(&mut Profile, u64) -> Result<T>) -> Result<T> {
        self.commit(None, change)
    }

    fn commit<T>(
        &mut self,
        update: Option<(&Snapshot, &Update)>,
        change: impl FnOnce(&mut Profile, u64) -> Result<T>,
    ) -> Result<T> {
        let old = self.stamp.ok_or(Error::Stale)?;
        let generation = old.generation.checked_add(1).ok_or(Error::Corrupt)?;
        let mut files = self.locked(true)?;
        let mut next = self.profile.clone();
        let value = change(&mut next, generation)?;
        let mut view = self.view;
        // Never publish a profile pointing at a missing or truncated view.
        // The full digest was checked on open. Recheck just the fixed header
        // and committed length here so local writes stay independent of log size.
        let mut active = open_file(&self.path.join(VIEWS[view.slot()]), false)?;
        view::check(&mut active, &old.id, view)?;
        let inactive = self.path.join(VIEWS[1 - view.slot()]);
        if let Some((state, delta)) = update
            && delta.frontier.size() != state.frontier.size()
        {
            let number = view.generation.checked_add(1).ok_or(Error::Corrupt)?;
            let mut file = open_file(&inactive, true)?;
            self.stamp = None;
            file.set_len(0)?;
            view = view::write(&mut file, &old.id, number, state, Some(delta))?;
            self.sync(&file, 1)?;
        } else {
            check_file(&inactive)?;
        }
        let payload = next.encode(&self.binding, view);
        // From this point a failed write may leave a complete new generation.
        self.stamp = None;
        let new = &mut files.0[1 - old.slot()];
        let stamp =
            write_profile(new, old.id, generation, &payload).map_err(Error::CommitUnknown)?;
        self.sync(new, 2).map_err(Error::CommitUnknown)?;
        let previous = &files.0[old.slot()];
        previous.set_len(0).map_err(Error::CommitUnknown)?;
        self.sync(previous, 3).map_err(Error::CommitUnknown)?;
        self.profile = next;
        self.view = view;
        self.stamp = Some(stamp);
        Ok(value)
    }

    fn sync(&self, file: &File, _step: u8) -> io::Result<()> {
        #[cfg(test)]
        return (self.sync)(file, _step);
        #[cfg(not(test))]
        file.sync_all()
    }

    pub fn authorize(
        &mut self,
        id: Identity,
        pending: &Pending,
        raw: &[u8],
        key: Option<&DecapsulationKey1024>,
    ) -> Result<()> {
        self.write(|profile, generation| {
            let owner = profile.owner(id)?;
            if let Some(key) = key {
                if pending.ek.as_deref() != Some(key.encapsulation_key()) {
                    return Err(Error::KeyMismatch);
                }
                owner.save(key)?;
            }
            owner.state.authorized.insert(pending.leaf_hash);
            owner.state.pending = Some(pending.clone());
            owner.raw = Some(raw.to_vec());
            owner.reconcile(generation);
            Ok(())
        })
    }

    #[cfg(feature = "sync")]
    pub fn defer(&mut self, status: actual_trash_keys::client::Freshness) -> Result<()> {
        self.write(|profile, _| {
            profile.freshness = Some(status);
            Ok(())
        })
    }

    pub fn apply(&mut self, state: &Snapshot, update: &Update) -> Result<()> {
        self.commit(Some((state, update)), |profile, generation| {
            profile.apply(update, generation)
        })
    }
}

#[cfg(test)]
mod tests;
