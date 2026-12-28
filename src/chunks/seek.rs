//! Verified `O(1)` seekable chunk access for `DecryptReader` (§6.2.2).
use std::io::{Read, Seek, SeekFrom};

use verified_garbage::mldsa87::PreparedVerifyingKey87;

use super::{ChunkBuf, ChunkMeta, open_chunk_header, read_and_verify_trailer, read_exact_growing};
use crate::{
    Error, Identities, MAX_MESSAGE_LEN, boxed,
    dem::Dem,
    header::Opened,
    io_util::read_exact,
    layout::{
        CHUNK_HEADER_SIZE, TRAILER_SIZE, body_len, chunk_count, chunk_offset, chunk_size,
        min_frame_len, padme,
    },
};

/// Verified metadata needed for `O(1)` seekable chunk reads (§6.2.2).
pub(crate) struct SeekableState {
    cm: [u8; 64],
    dem: Dem,
    base: u64,
    header_len: u64,
    pub(crate) payload_len: u64,
    ephem_vk: Box<PreparedVerifyingKey87>,
}

impl SeekableState {
    pub(crate) fn open<R: Read + Seek>(
        opened: Opened,
        base: u64,
        frame_len: u64,
        input: &mut R,
    ) -> Result<(Identities, Self), Error> {
        if !(min_frame_len(opened.header_len)..=MAX_MESSAGE_LEN).contains(&frame_len)
            || padme(frame_len) != frame_len
        {
            return Err(Error::InvalidMessage);
        }
        input.seek(SeekFrom::Start(base + frame_len - TRAILER_SIZE as u64))?;
        let (l_trailer, _) =
            read_and_verify_trailer(&opened.dem, &opened.cm, &opened.ephem_vk, input)?;
        let b = body_len(l_trailer).map_err(|_| Error::InvalidMessage)?;
        let m = opened.header_len + b + TRAILER_SIZE as u64;
        if frame_len != padme(m) {
            return Err(Error::InvalidMessage);
        }
        Ok((
            opened.identities,
            Self {
                cm: opened.cm,
                dem: opened.dem,
                base,
                header_len: opened.header_len,
                payload_len: l_trailer,
                ephem_vk: opened.ephem_vk,
            },
        ))
    }

    pub(crate) fn chunk_len(&self, i: u64) -> Result<usize, Error> {
        chunk_size(self.payload_len, i)
    }

    pub(crate) fn read_chunk<R: Read + Seek>(
        &mut self,
        input: &mut R,
        i: u64,
        out: &mut ChunkBuf,
    ) -> Result<(), Error> {
        let expected_len = self.chunk_len(i)?;

        let n = chunk_count(self.payload_len);
        let offset = self.base + chunk_offset(self.header_len, i);
        input.seek(SeekFrom::Start(offset))?;
        let mut hdr_bytes = boxed::zeroed::<CHUNK_HEADER_SIZE>();
        read_exact(input, &mut *hdr_bytes)?;
        let hdr = open_chunk_header(&self.dem, &self.cm, i, hdr_bytes)?;
        let ChunkMeta {
            len: len_i,
            is_final: is_final_i,
        } = hdr.meta();
        let expect_final = i == n - 1;
        if len_i as usize != expected_len || is_final_i != expect_final {
            return Err(Error::InvalidMessage);
        }
        read_exact_growing(input, expected_len, out)?;
        if !hdr.verify_and_decrypt(&self.cm, i, &self.ephem_vk, true, out) {
            return Err(Error::InvalidMessage);
        }
        Ok(())
    }
}
