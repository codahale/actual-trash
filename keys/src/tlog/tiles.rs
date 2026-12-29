//! Immutable full tiles and their historical prefixes (§§5, 7.2, 8.2).

use super::{Error, Frontier, Hash, leaf_hash};

/// Entries per full hash or event tile.
pub const TILE_WIDTH: usize = 256;
/// Largest hash tile level addressable with a u64 tree size.
pub const MAX_TILE_LEVEL: u64 = 7;
/// Maximum length of a raw event excluding the four-byte frame header.
pub const MAX_TILE_ENTRY_SIZE: usize = 16_384;

fn available(count: u64, index: u64) -> Option<usize> {
    let start = index.checked_mul(TILE_WIDTH as u64)?;
    let width = count.checked_sub(start)?.min(TILE_WIDTH as u64);
    (width > 0).then_some(width as usize)
}

/// A hash tile at a particular tree size. Width 256 denotes a full tile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HashTile {
    level: u64,
    index: u64,
    width: usize,
}

impl HashTile {
    /// Select the complete subtrees available at this level, or return
    /// `None` if the requested tile does not exist.
    pub fn for_size(size: u64, level: u64, index: u64) -> Option<Self> {
        if level > MAX_TILE_LEVEL {
            return None;
        }
        let width = available(size >> (8 * level), index)?;
        Some(Self {
            level,
            index,
            width,
        })
    }

    pub fn level(self) -> u64 {
        self.level
    }

    pub fn index(self) -> u64 {
        self.index
    }

    pub fn width(self) -> usize {
        self.width
    }

    /// Borrow the exact wire encoding of this tile.
    pub fn encode(self, hashes: &[Hash]) -> Result<&[u8], Error> {
        if hashes.len() != self.width {
            return Err(Error::InvalidTile);
        }
        Ok(hashes.as_flattened())
    }

    /// Decode exactly the expected number of hashes without copying.
    pub fn decode(self, bytes: &[u8]) -> Result<&[Hash], Error> {
        if bytes.len() != self.width * 64 {
            return Err(Error::InvalidTile);
        }
        Ok(bytes.as_chunks::<64>().0)
    }

    /// Serve an earlier immutable width from the current tile.
    pub fn prefix(self, bytes: &[u8], width: usize) -> Result<&[u8], Error> {
        if !(1..=self.width).contains(&width) {
            return Err(Error::InvalidTile);
        }
        self.decode(bytes)?;
        Ok(&bytes[..width * 64])
    }
}

/// A sequence of length-prefixed log entries. Width 256 denotes a full tile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EventTile {
    index: u64,
    width: usize,
}

impl EventTile {
    /// Select the events available at this index, or return `None` if absent.
    pub fn for_size(size: u64, index: u64) -> Option<Self> {
        Some(Self {
            index,
            width: available(size, index)?,
        })
    }

    pub fn index(self) -> u64 {
        self.index
    }

    pub fn width(self) -> usize {
        self.width
    }

    /// Frame exactly this many raw entries, independently of their validity.
    pub fn encode<'a>(self, entries: impl IntoIterator<Item = &'a [u8]>) -> Result<Vec<u8>, Error> {
        let mut entries = entries.into_iter();
        let mut bytes = Vec::new();
        for _ in 0..self.width {
            let entry = entries.next().ok_or(Error::InvalidTile)?;
            if entry.len() > MAX_TILE_ENTRY_SIZE {
                return Err(Error::InvalidTile);
            }
            bytes.extend_from_slice(&(entry.len() as u32).to_be_bytes());
            bytes.extend_from_slice(entry);
        }
        if entries.next().is_some() {
            return Err(Error::InvalidTile);
        }
        Ok(bytes)
    }

    /// Validate the stored tile and return the exact prefix for a historical width.
    pub fn prefix(self, bytes: &[u8], width: usize) -> Result<&[u8], Error> {
        if !(1..=self.width).contains(&width) {
            return Err(Error::InvalidTile);
        }
        let mut rest = bytes;
        let mut end = 0;
        for n in 1..=self.width {
            let len = frame_size(rest)?;
            rest = rest.get(len..).ok_or(Error::InvalidTile)?;
            if n == width {
                end = bytes.len() - rest.len();
            }
        }
        if !rest.is_empty() {
            return Err(Error::InvalidTile);
        }
        Ok(&bytes[..end])
    }

    /// Stream all entries in this tile.
    pub fn decoder(self) -> EventDecoder {
        EventDecoder {
            remaining: self.width,
            buffer: Vec::new(),
            skip: 0,
            expected: Vec::new(),
            prefix: Frontier::default(),
            failed: false,
        }
    }

    /// Resume at the supplied frontier. Verify the previously seen portion
    /// of this tile before delivering any new entries (§8.2 step 3).
    pub fn resume(self, frontier: &Frontier) -> Result<EventDecoder, Error> {
        let skip = (frontier.size() % TILE_WIDTH as u64) as usize;
        if self.index != frontier.size() / TILE_WIDTH as u64 || skip > self.width {
            return Err(Error::InvalidTile);
        }
        let mut decoder = self.decoder();
        decoder.skip = skip;
        let roots = frontier.roots();
        decoder.expected = roots[roots.len() - skip.count_ones() as usize..].to_vec();
        Ok(decoder)
    }
}

fn frame_size(bytes: &[u8]) -> Result<usize, Error> {
    let len = u32::from_be_bytes(*bytes.first_chunk().ok_or(Error::InvalidTile)?);
    if len > MAX_TILE_ENTRY_SIZE as u32 {
        return Err(Error::InvalidTile);
    }
    Ok(4 + len as usize)
}

/// Incremental decoder holding at most one frame. Stage all effects until
/// [Self::finish] succeeds and the final log root matches the checkpoint.
pub struct EventDecoder {
    remaining: usize,
    buffer: Vec<u8>,
    skip: usize,
    expected: Vec<Hash>,
    prefix: Frontier,
    failed: bool,
}

impl EventDecoder {
    /// Supply an arbitrary fragment. The callback sees raw entries without
    /// length prefixes, including zero-length entries and unknown tags.
    pub fn feed(&mut self, mut bytes: &[u8], mut entry: impl FnMut(&[u8])) -> Result<(), Error> {
        if self.failed {
            return Err(Error::InvalidTile);
        }
        self.failed = true;
        while !bytes.is_empty() {
            if self.remaining == 0 {
                return Err(Error::InvalidTile);
            }
            if self.buffer.len() < 4 {
                let take = (4 - self.buffer.len()).min(bytes.len());
                self.buffer.extend_from_slice(&bytes[..take]);
                bytes = &bytes[take..];
                if self.buffer.len() < 4 {
                    break;
                }
            }
            let len = frame_size(&self.buffer)?;
            let take = (len - self.buffer.len()).min(bytes.len());
            self.buffer.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.buffer.len() != len {
                break;
            }
            let raw = &self.buffer[4..];
            if self.skip > 0 {
                self.prefix.append(leaf_hash(raw))?;
                self.skip -= 1;
                if self.skip == 0 && self.prefix.roots() != self.expected {
                    return Err(Error::PrefixMismatch);
                }
            } else {
                entry(raw);
            }
            self.remaining -= 1;
            self.buffer.clear();
        }
        self.failed = false;
        Ok(())
    }

    /// Require exact completion, including the last frame and no trailing bytes.
    pub fn finish(self) -> Result<(), Error> {
        if self.failed || self.remaining != 0 {
            return Err(Error::InvalidTile);
        }
        Ok(())
    }
}
