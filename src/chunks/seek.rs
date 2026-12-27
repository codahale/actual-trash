//! Verified `O(1)` seekable chunk access for `DecryptReader` (§6.2.2).
use std::io::{Read, Seek, SeekFrom};

use super::{ChunkBuf, ChunkMeta, open_chunk_header, read_and_verify_trailer, read_exact_growing};
use crate::{
    Error, MAX_MESSAGE_LEN, boxed,
    dem::Dem,
    header::Opened,
    hypertree::{WOTS_N, open_and_verify_subtree_cert},
    io_util::read_exact,
    layout::{
        CHUNK_HEADER_SIZE, LAYER_STRIDES, SUBTREE_CERT_SIZE, TRAILER_SIZE, body_len, cert_offset,
        chunk_count, chunk_hdr_offset, chunk_size, min_frame_len, padme,
    },
};

/// Verified metadata needed for `O(1)` seekable chunk reads (§6.2.2).
pub(crate) struct SeekableState {
    cm: [u8; 64],
    dem: Dem,
    base: u64,
    header_len: u64,
    pub(crate) payload_len: u64,
    ht_root: [u8; WOTS_N],
    cached_roots: [Option<(u32, [u8; WOTS_N])>; 3],
}

impl SeekableState {
    pub(crate) fn open<R: Read + Seek>(
        opened: Opened,
        base: u64,
        frame_len: u64,
        input: &mut R,
    ) -> Result<Self, Error> {
        if !(min_frame_len(opened.header_len)..=MAX_MESSAGE_LEN).contains(&frame_len)
            || padme(frame_len) != frame_len
        {
            return Err(Error::InvalidMessage);
        }
        input.seek(SeekFrom::Start(base + frame_len - TRAILER_SIZE as u64))?;
        let (l_trailer, _) =
            read_and_verify_trailer(&opened.dem, &opened.cm, &opened.trailer_pk, input)?;
        let b = body_len(l_trailer).map_err(|_| Error::InvalidMessage)?;
        let m = opened.header_len + b + TRAILER_SIZE as u64;
        if frame_len != padme(m) {
            return Err(Error::InvalidMessage);
        }
        Ok(Self {
            cm: opened.cm,
            dem: opened.dem,
            base,
            header_len: opened.header_len,
            payload_len: l_trailer,
            ht_root: opened.ht_root,
            cached_roots: [None; 3],
        })
    }

    pub(crate) fn chunk_len(&self, i: u64) -> Result<usize, Error> {
        chunk_size(self.payload_len, i)
    }

    fn ensure_subtree_root<R: Read + Seek>(
        &mut self,
        input: &mut R,
        i: u64,
    ) -> Result<[u8; WOTS_N], Error> {
        let mut parent = self.ht_root;
        let mut cert_buf = None;
        for (idx, &(layer, stride)) in LAYER_STRIDES.iter().enumerate() {
            let t_l = (i / stride) as u32;
            if let Some((cached_t, cached_root)) = self.cached_roots[idx]
                && cached_t == t_l
            {
                parent = cached_root;
                continue;
            }
            // Invalidate deeper layers when switching to a different subtree.
            for slot in &mut self.cached_roots[idx..] {
                *slot = None;
            }
            let buf = cert_buf.get_or_insert_with(boxed::zeroed::<SUBTREE_CERT_SIZE>);
            let offset = self.base + cert_offset(self.header_len, layer, t_l);
            input.seek(SeekFrom::Start(offset))?;
            read_exact(input, &mut **buf)?;
            let root_l =
                open_and_verify_subtree_cert(&self.dem, &self.cm, layer, t_l, &parent, buf)?;
            self.cached_roots[idx] = Some((t_l, root_l));
            parent = root_l;
        }
        Ok(parent)
    }

    pub(crate) fn read_chunk<R: Read + Seek>(
        &mut self,
        input: &mut R,
        i: u64,
        out: &mut ChunkBuf,
    ) -> Result<(), Error> {
        let expected_len = self.chunk_len(i)?;
        let expected_root = self.ensure_subtree_root(input, i)?;

        let n = chunk_count(self.payload_len);
        let offset = self.base + chunk_hdr_offset(self.header_len, i);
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
        if !hdr.verify_and_decrypt(&self.cm, i, &expected_root, true, out) {
            return Err(Error::InvalidMessage);
        }
        Ok(())
    }
}
