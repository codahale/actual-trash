//! The durable portion of a view is a frontier followed by sorted identity
//! records. The profile binds the exact length and digest of this prefix.
//! Any bytes after it are an optional partial tile, checked by Client::restore.
use super::{Error, Result};
use actual_trash_keys::{
    EncapsulationKey1024 as Key, Identity, State,
    client::{Snapshot, Update},
    tlog::{Frontier, Hash, MAX_TILE_ENTRY_SIZE, TILE_WIDTH},
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
};
use verified_garbage::hashes::sha512::Sha512;

const MAGIC: &[u8; 5] = b"ATCV\x01";
const BUFFER: usize = 64 * 1024;

#[derive(Clone, Copy)]
pub(super) struct View {
    pub generation: u64,
    pub length: u64,
    pub digest: Hash,
}

impl View {
    pub fn slot(&self) -> usize {
        (self.generation & 1) as usize
    }
}

#[derive(Default)]
struct Digest {
    hash: Sha512,
    length: u64,
}

impl Digest {
    fn add(&mut self, bytes: &[u8]) {
        self.hash.update(bytes);
        self.length += bytes.len() as u64;
    }
}

struct Hashed<T> {
    inner: T,
    digest: Digest,
}

impl<T: Write> Write for Hashed<T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(bytes)?;
        self.digest.add(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<T: Read> Read for Hashed<T> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(bytes)?;
        self.digest.add(&bytes[..n]);
        Ok(n)
    }
}

pub(super) fn write(
    file: &mut File,
    id: &[u8; 16],
    generation: u64,
    old: &Snapshot,
    update: Option<&Update>,
) -> Result<View> {
    let frontier = update.map_or(&old.frontier, |u| &u.frontier);
    let mut out = BufWriter::with_capacity(
        BUFFER,
        Hashed {
            inner: file,
            digest: Digest::default(),
        },
    );
    out.write_all(MAGIC)?;
    out.write_all(id)?;
    out.write_all(&generation.to_be_bytes())?;
    out.write_all(&frontier.size().to_be_bytes())?;
    out.write_all(frontier.roots().as_flattened())?;

    let mut previous = old.identities.iter().peekable();
    let mut changes = update.into_iter().flat_map(|u| &u.identities).peekable();
    while previous.peek().is_some() || changes.peek().is_some() {
        let (identity, state) = match (previous.peek(), changes.peek()) {
            (Some((a, _)), Some((b, _))) if a < b => previous.next().unwrap(),
            (Some((a, _)), Some((b, _))) if a == b => {
                previous.next();
                changes.next().unwrap()
            }
            (_, Some(_)) => changes.next().unwrap(),
            _ => previous.next().unwrap(),
        };
        out.write_all(identity.as_bytes())?;
        match state {
            State::Revoked => out.write_all(&[0])?,
            State::Active { seq, ek, leaf_hash } => {
                out.write_all(&[if ek.is_some() { 2 } else { 1 }])?;
                out.write_all(&seq.to_be_bytes())?;
                out.write_all(leaf_hash)?;
                if let Some(key) = ek {
                    out.write_all(key.as_bytes())?;
                }
            }
        }
    }
    let Hashed {
        inner: file,
        digest,
    } = out.into_inner().map_err(|e| e.into_error())?;
    if let Some(tile) = update.and_then(|u| u.partial_tile.as_deref()) {
        file.write_all(tile)?;
    }
    Ok(View {
        generation,
        length: digest.length,
        digest: digest.hash.finalize(),
    })
}

fn read_exact(input: &mut impl Read, bytes: &mut [u8]) -> Result<()> {
    input.read_exact(bytes).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Error::Corrupt
        } else {
            Error::Io(e)
        }
    })
}

fn take<const N: usize>(input: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    read_exact(input, &mut bytes)?;
    Ok(bytes)
}

fn header(input: &mut impl Read, id: &[u8; 16], view: View) -> Result<()> {
    let bytes = take::<{ MAGIC.len() + 16 + 8 }>(input)?;
    if &bytes[..5] != MAGIC {
        return Err(Error::Schema);
    }
    if &bytes[5..21] != id || bytes[21..] != view.generation.to_be_bytes() {
        return Err(Error::Corrupt);
    }
    Ok(())
}

pub(super) fn check(file: &mut File, id: &[u8; 16], view: View) -> Result<()> {
    if file.metadata()?.len() < view.length {
        return Err(Error::Corrupt);
    }
    header(file, id, view)
}

pub(super) fn read(file: &mut File, id: &[u8; 16], view: View) -> Result<Snapshot> {
    let len = file.metadata()?.len();
    let extra = len.checked_sub(view.length).ok_or(Error::Corrupt)?;
    let mut input = BufReader::with_capacity(
        BUFFER,
        Hashed {
            inner: file.take(view.length),
            digest: Digest::default(),
        },
    );
    header(&mut input, id, view)?;
    let size = u64::from_be_bytes(take(&mut input)?);
    let mut roots = vec![[0; 64]; size.count_ones() as usize];
    read_exact(&mut input, roots.as_flattened_mut())?;
    let frontier = Frontier::restore(size, &roots).map_err(|_| Error::Corrupt)?;
    let mut identities = BTreeMap::new();
    let mut remaining = size;
    while !input.fill_buf()?.is_empty() {
        let id = Identity::from_bytes(take(&mut input)?);
        if identities
            .last_key_value()
            .is_some_and(|(prev, _)| *prev >= id)
        {
            return Err(Error::Corrupt);
        }
        // An active identity at sequence n required at least n+1 entries.
        remaining = remaining.checked_sub(1).ok_or(Error::Corrupt)?;
        let [tag] = take(&mut input)?;
        let state = match tag {
            0 => State::Revoked,
            1 | 2 => {
                let seq = u64::from_be_bytes(take(&mut input)?);
                remaining = remaining.checked_sub(seq).ok_or(Error::Corrupt)?;
                let leaf_hash = take(&mut input)?;
                let ek = if tag == 2 {
                    Some(Box::new(
                        Key::from_bytes(&take(&mut input)?).map_err(|_| Error::Corrupt)?,
                    ))
                } else {
                    None
                };
                State::Active { seq, ek, leaf_hash }
            }
            _ => return Err(Error::Corrupt),
        };
        identities.insert(id, state);
    }
    let digest = input.into_inner().digest;
    if digest.length != view.length || digest.hash.finalize() != view.digest {
        return Err(Error::Corrupt);
    }
    let width = size % TILE_WIDTH as u64;
    let mut partial_tile = Vec::new();
    if (width * 4..=width * (4 + MAX_TILE_ENTRY_SIZE as u64)).contains(&extra) {
        partial_tile.resize(extra as usize, 0);
        file.read_exact(&mut partial_tile)?;
    }
    Ok(Snapshot {
        identities,
        frontier,
        partial_tile,
        ..Snapshot::default()
    })
}
