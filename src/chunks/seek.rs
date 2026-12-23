//! Verified `O(1)` seekable chunk access for `DecryptReader` (§6.2.2).
use std::io::{Read, Seek, SeekFrom};

use zeroize::Zeroizing;

use super::{
    CHUNK_SIG_CTX, ChunkBuf, OpenedChunkHeader, chunk_digest, first_chunk_hash, open_chunk_header,
    parse_chunk_meta, read_and_verify_trailer, read_exact_growing,
};
use crate::{
    CHUNK_SIZE, Error, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, PublicKey,
    dem::Dem,
    header::Opened,
    io_util::read_exact,
    layout::{
        CHUNK_HEADER_SIZE, TRAILER_SIZE, body_len, chunk_count, chunk_offset, chunk_size,
        min_multi_chunk_frame_len,
    },
};

/// Verified metadata needed for `O(1)` seekable chunk reads (§6.2.2).
pub(crate) struct SeekableState {
    pub(crate) cm: [u8; 64],
    pub(crate) dem: Dem,
    pub(crate) sender: PublicKey,
    pub(crate) base: u64,
    pub(crate) header_len: u64,
    pub(crate) payload_len: u64,
    pub(crate) padding_len: u64,
    pub(crate) h_0: [u8; 64],
}

impl SeekableState {
    pub(crate) fn open<R: Read + Seek>(
        opened: Opened,
        base: u64,
        frame_len: u64,
        input: &mut R,
    ) -> Result<Self, Error> {
        if frame_len > MAX_MESSAGE_LEN {
            return Err(Error::InvalidMessage);
        }
        let (payload_len, pad) = if opened.is_final_0 {
            let l = u64::from(opened.len_0);
            let p = opened.header_len + l + opened.p_0;
            if frame_len != p {
                return Err(Error::InvalidMessage);
            }
            (l, opened.p_0)
        } else {
            if frame_len < min_multi_chunk_frame_len(opened.header_len) {
                return Err(Error::InvalidMessage);
            }
            input.seek(SeekFrom::Start(base + frame_len - TRAILER_SIZE as u64))?;
            let (p_trailer, l_trailer) =
                read_and_verify_trailer(&opened.dem, &opened.cm, &opened.identities.sender, input)?;
            if l_trailer <= CHUNK_SIZE as u64 || l_trailer > MAX_PAYLOAD_LEN {
                return Err(Error::InvalidMessage);
            }
            let b = body_len(l_trailer).map_err(|_| Error::InvalidMessage)?;
            let m = opened.header_len + b + TRAILER_SIZE as u64;
            if p_trailer != frame_len || !(m..=MAX_MESSAGE_LEN).contains(&p_trailer) {
                return Err(Error::InvalidMessage);
            }
            (l_trailer, p_trailer - m)
        };
        Ok(Self {
            cm: opened.cm,
            dem: opened.dem,
            sender: opened.identities.sender,
            base,
            header_len: opened.header_len,
            payload_len,
            padding_len: pad,
            h_0: opened.h_0,
        })
    }

    pub(crate) fn chunk_len(&self, i: u64) -> Result<usize, Error> {
        chunk_size(self.payload_len, i)
    }

    pub(crate) fn read_chunk<R: Read + Seek>(
        &self,
        input: &mut R,
        i: u64,
        out: &mut ChunkBuf,
    ) -> Result<(), Error> {
        let expected_len = self.chunk_len(i)?;
        let offset = self.base + chunk_offset(self.header_len, i);
        input.seek(SeekFrom::Start(offset))?;
        if i == 0 {
            read_exact_growing(input, expected_len, out)?;
            if first_chunk_hash(out) != self.h_0 {
                return Err(Error::InvalidMessage);
            }
            self.dem.apply_chunk(0, out);
            return Ok(());
        }

        let n = chunk_count(self.payload_len);
        let mut hdr_bytes = Zeroizing::new([0u8; CHUNK_HEADER_SIZE]);
        read_exact(input, &mut *hdr_bytes)?;
        let OpenedChunkHeader {
            meta: meta_bytes,
            sig: sig_i,
            body_key,
        } = open_chunk_header(&self.dem, &self.cm, i, &mut hdr_bytes)?;
        let (len_i, is_final_i, p_i) = parse_chunk_meta(meta_bytes)?;
        let expect_final = i == n - 1;
        let expect_pad = if expect_final { self.padding_len } else { 0 };
        if len_i as usize != expected_len || is_final_i != expect_final || p_i != expect_pad {
            return Err(Error::InvalidMessage);
        }
        read_exact_growing(input, expected_len, out)?;
        let d_i = chunk_digest(&self.cm, i, meta_bytes, out);
        self.sender
            .vk()
            .verify(&d_i, CHUNK_SIG_CTX, sig_i)
            .map_err(|_| Error::InvalidMessage)?;
        Dem::apply_chunk_with_key(&body_key, out);
        Ok(())
    }
}
