//! A single replaced profile. A separate file serializes the compare and
//! replace, never spanning a network request or a message operation.
//! Keep the certificate and frontier independently repairable. Their loss
//! cannot erase the high water mark, revocations or recovery evidence.

use super::{Deployment, Error, Evidence, Hash, Profile, Result, Sha512, codec};
use actual_trash_keys::tlog::Frontier;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 5] = b"ATTC\x01";
const PROFILE: &str = "profile";
const LOCK: &str = "lock";
const STAGING: &str = ".actual-trash-profile.tmp";

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "sync"))]
pub(super) mod fault {
    use std::{cell::Cell, io};

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Point {
        BeforePersist,
        AfterPersist,
    }

    // The recovery tests use a single-threaded runtime. Each fault fires once,
    // including when a recovery write happens while opening a new handle.
    thread_local! {
        static NEXT: Cell<Option<(Point, usize)>> = const { Cell::new(None) };
    }

    pub fn arm(point: Point, skip: usize) {
        assert!(NEXT.replace(Some((point, skip))).is_none());
    }

    pub(super) fn check(point: Point) -> io::Result<()> {
        if let Some((target, skip)) = NEXT.get()
            && target == point
        {
            NEXT.set(skip.checked_sub(1).map(|n| (target, n)));
            if skip == 0 {
                return Err(io::Error::other("injected profile write failure"));
            }
        }
        Ok(())
    }
}

pub(super) struct Storage {
    path: PathBuf,
    binding: Hash,
    stamp: Option<Hash>,
    generation: [u8; 16],
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.write(true).custom_flags(0x0200_0000);
    }
    options.open(dir)?.sync_all()
}

fn check_file(path: &Path) -> Result<()> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() {
        return Err(Error::Corrupt);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

fn lock(root: &Path) -> Result<File> {
    let path = root.join(LOCK);
    check_file(&path)?;
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    file.lock()?;
    Ok(file)
}

// The profile lock excludes live writers. Only a rename commits a profile,
// so even a complete staging file left by a crashed writer must be discarded.
fn discard_staged(root: &Path) -> Result<()> {
    let path = root.join(STAGING);
    match check_file(&path) {
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(()) => Ok(fs::remove_file(path)?),
    }
}

fn stage(root: &Path) -> Result<tempfile::NamedTempFile> {
    // Another process may have crashed since this handle was opened.
    discard_staged(root)?;
    Ok(tempfile::Builder::new()
        .prefix(STAGING)
        .rand_bytes(0)
        .tempfile_in(root)?)
}

fn read(root: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let path = root.join(PROFILE);
    check_file(&path)?;
    let mut file = File::open(path)?;
    let len = usize::try_from(file.metadata()?.len()).map_err(|_| Error::Corrupt)?;
    let mut bytes = Zeroizing::new(Vec::new());
    // Allocate once. Growing a buffer can leave seeds in freed allocations.
    bytes.try_reserve_exact(len).map_err(|_| Error::Corrupt)?;
    bytes.resize(len, 0);
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    input.split_off(..len).ok_or(Error::Corrupt)
}

fn length(input: &mut &[u8]) -> Result<usize> {
    usize::try_from(u64::from_be_bytes(take(input, 8)?.try_into().unwrap()))
        .map_err(|_| Error::Corrupt)
}

impl Storage {
    #[cfg(feature = "sync")]
    pub(super) fn root(&self) -> &Path {
        &self.path
    }
    // Incidental openings may outnumber contacts by orders of magnitude.
    // Check just the generation under the lock before verifying them.
    #[cfg(feature = "sync")]
    pub(super) fn serial(&self) -> Result<File> {
        let guard = lock(&self.path)?;
        let mut header = [0; MAGIC.len() + 64 + 16];
        File::open(self.path.join(PROFILE))?.read_exact(&mut header)?;
        if self.stamp.is_none() || header.last_chunk() != Some(&self.generation) {
            return Err(Error::Stale);
        }
        Ok(guard)
    }
    #[cfg(feature = "sync")]
    pub(super) fn invalidate(&mut self) {
        self.stamp = None;
    }
    pub(super) fn create(path: &Path, binding: Hash, profile: &Profile) -> Result<Self> {
        let mut builder = fs::DirBuilder::new();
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
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let guard = options.open(path.join(LOCK))?;
        guard.lock()?;
        guard.sync_all()?;
        let mut store = Self {
            path,
            binding,
            stamp: None,
            generation: [0; 16],
        };
        store.save(profile, None)?;
        sync_dir(store.path.parent().ok_or(Error::Configuration)?)?;
        Ok(store)
    }

    pub(super) fn open(path: &Path, deployment: &Deployment<'_>) -> Result<(Self, Profile)> {
        let path = path.canonicalize().map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                Error::Uninitialized
            } else {
                Error::Io(e)
            }
        })?;
        let binding = deployment.binding()?;
        let _guard = lock(&path)?;
        discard_staged(&path)?;
        // A process exit can precede directory sync after rename.
        sync_dir(&path)?;
        let bytes = read(&path)?;
        let mut input = bytes.strip_prefix(MAGIC).ok_or(Error::Corrupt)?;
        if take(&mut input, 64)? != binding {
            return Err(Error::Configuration);
        }
        let generation = take(&mut input, 16)?.try_into().unwrap();
        let len = length(&mut input)?;
        let payload = take(&mut input, len)?;
        let len = length(&mut input)?;
        let intent = take(&mut input, len)?;
        let cert_len = length(&mut input)?;
        let cert_hash = take(&mut input, 64)?;
        let expected = Sha512::digest(&bytes[..bytes.len() - input.len()]);
        if take(&mut input, 64)? != expected {
            return Err(Error::Corrupt);
        }
        let mut profile = codec::decode(payload, deployment)?;
        let mut store = Self {
            path,
            binding,
            generation,
            stamp: Some(Sha512::digest(&bytes)),
        };
        if let Some((cert, roots)) = input.split_at_checked(cert_len)
            && Sha512::digest(cert) == cert_hash
            && let Ok(checked) = deployment.pins()?.verify(cert)
            && let Some(highest) = profile.pin.highest
            && (checked.body().tree_size() == highest
                || profile.pin.reset && checked.body().tree_size() < highest)
        {
            profile.pin.certificate = Some(cert.into());
            let (hashes, extra) = roots.as_chunks::<64>();
            if extra.is_empty()
                && let Ok(f) = Frontier::restore(checked.body().tree_size(), hashes)
                && checked.body().check_frontier(&f).is_ok()
            {
                profile.pin.frontier = Some(f);
            }
        }
        if !intent.is_empty() {
            let evidence = Evidence::decode(intent)?;
            evidence.apply(&mut profile);
            store.save(&profile, None)?;
        }
        Ok((store, profile))
    }

    pub(super) fn acquire(&self) -> Result<File> {
        let guard = lock(&self.path)?;
        if self.stamp != Some(Sha512::digest(&read(&self.path)?)) {
            return Err(Error::Stale);
        }
        Ok(guard)
    }

    // Caller holds the comparison lock. A mutation gets its own random
    // stamp even if the same logical state is installed twice.
    pub(super) fn save(&mut self, profile: &Profile, intent: Option<&Evidence>) -> Result<()> {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|_| Error::Randomness)?;
        let data = codec::encode(profile);
        let intent = intent.map(Evidence::encode).unwrap_or_default();
        let cert = profile.pin.certificate.as_deref().unwrap_or_default();
        let roots = profile
            .pin
            .frontier
            .as_ref()
            .map_or(&[][..], |f| f.roots().as_flattened());
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            5 + 64 + 16 + 24 + 128 + data.len() + intent.len() + cert.len() + roots.len(),
        ));
        bytes.extend(MAGIC);
        bytes.extend(self.binding);
        bytes.extend(id);
        for raw in [data.as_slice(), intent.as_slice()] {
            bytes.extend((raw.len() as u64).to_be_bytes());
            bytes.extend_from_slice(raw);
        }
        bytes.extend((cert.len() as u64).to_be_bytes());
        bytes.extend(Sha512::digest(cert));
        let digest = Sha512::digest(&bytes);
        bytes.extend(digest);
        bytes.extend_from_slice(cert);
        bytes.extend_from_slice(roots);
        let mut tmp = stage(&self.path)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        #[cfg(all(test, feature = "sync"))]
        fault::check(fault::Point::BeforePersist)?;
        self.stamp = None;
        tmp.persist(self.path.join(PROFILE))
            .map_err(|e| Error::CommitUnknown(e.error))?;
        #[cfg(all(test, feature = "sync"))]
        fault::check(fault::Point::AfterPersist).map_err(Error::CommitUnknown)?;
        sync_dir(&self.path).map_err(Error::CommitUnknown)?;
        self.stamp = Some(Sha512::digest(&bytes));
        self.generation = id;
        Ok(())
    }
}
