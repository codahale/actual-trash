//! Shared logical position and verified leaf cache for seekable readers.
use std::io::{self, BufRead, Read, SeekFrom};

use super::ChunkBuf;
use crate::{CHUNK_SIZE, Error};

pub(crate) struct LeafBuffer {
    pub(crate) position: u64,
    pub(crate) cached: Option<u64>,
    bytes: ChunkBuf,
}

impl LeafBuffer {
    pub(crate) fn new(sensitive: bool) -> Self {
        Self {
            position: 0,
            cached: None,
            bytes: ChunkBuf::new(Vec::new(), sensitive),
        }
    }

    pub(crate) fn fill(
        &mut self,
        length: u64,
        load: impl FnOnce(u64, &mut ChunkBuf) -> Result<(), Error>,
    ) -> io::Result<&[u8]> {
        if self.position >= length {
            return Ok(&[]);
        }
        let i = self.position / CHUNK_SIZE as u64;
        if self.cached != Some(i) {
            // A failed load can overwrite part of the previously verified leaf.
            self.cached = None;
            load(i, &mut self.bytes).map_err(|err| match err {
                Error::Io(e) => e,
                Error::InvalidSignature => io::Error::new(io::ErrorKind::InvalidData, err),
                _ => io::Error::new(io::ErrorKind::InvalidData, Error::InvalidMessage),
            })?;
            self.cached = Some(i);
        }
        Ok(&self.bytes[(self.position % CHUNK_SIZE as u64) as usize..])
    }

    pub(crate) fn consume(&mut self, amt: usize, length: u64) {
        self.position = self.position.saturating_add(amt as u64).min(length);
    }

    pub(crate) fn seek(&mut self, pos: SeekFrom, length: u64) -> io::Result<u64> {
        self.position = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.position.checked_add_signed(n),
            SeekFrom::End(n) => length.checked_add_signed(n),
        }
        .filter(|&position| position <= length)
        .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.position)
    }
}

pub(crate) fn read_buffered(reader: &mut impl BufRead, buf: &mut [u8]) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let n = reader.fill_buf()?.read(buf)?;
    reader.consume(n);
    Ok(n)
}
