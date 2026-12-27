//! Verified `O(1)` seekable chunk access for `DecryptReader` (§6.2.2).
use std::io::{Read, Seek, SeekFrom};

use super::{
    ChunkBuf, ChunkMeta, chunk_digest, first_chunk_hash, open_chunk_header,
    read_and_verify_trailer, read_exact_growing,
};
use crate::{
    CHUNK_SIZE, Error, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, boxed,
    dem::Dem,
    header::Opened,
    hypertree::{WOTS_N, WotsAddr, open_and_verify_subtree_cert, verify_subtree_proof},
    io_util::read_exact,
    layout::{
        CHUNK_HEADER_SIZE, LAYER_STRIDES, MIN_MESSAGE_LEN, SUBTREE_CERT_SIZE, TRAILER_SIZE,
        body_len, cert_offset, chunk_count, chunk_hdr_offset, chunk_size,
        min_multi_chunk_frame_len, padme,
    },
};

/// Verified metadata needed for `O(1)` seekable chunk reads (§6.2.2).
pub(crate) struct SeekableState {
    cm: [u8; 64],
    dem: Dem,
    base: u64,
    header_len: u64,
    pub(crate) payload_len: u64,
    h_0: [u8; 64],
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
        if !(MIN_MESSAGE_LEN..=MAX_MESSAGE_LEN).contains(&frame_len)
            || padme(frame_len) != frame_len
        {
            return Err(Error::InvalidMessage);
        }
        let payload_len = if opened.is_final_0 {
            let l = u64::from(opened.len_0);
            if frame_len != padme(opened.header_len + l) {
                return Err(Error::InvalidMessage);
            }
            l
        } else {
            if frame_len < min_multi_chunk_frame_len(opened.header_len) {
                return Err(Error::InvalidMessage);
            }
            input.seek(SeekFrom::Start(base + frame_len - TRAILER_SIZE as u64))?;
            let l_trailer =
                read_and_verify_trailer(&opened.dem, &opened.cm, &opened.trailer_pk, input)?;
            if l_trailer <= CHUNK_SIZE as u64 || l_trailer > MAX_PAYLOAD_LEN {
                return Err(Error::InvalidMessage);
            }
            let b = body_len(l_trailer).map_err(|_| Error::InvalidMessage)?;
            let m = opened.header_len + b + TRAILER_SIZE as u64;
            if frame_len != padme(m) {
                return Err(Error::InvalidMessage);
            }
            l_trailer
        };
        Ok(Self {
            cm: opened.cm,
            dem: opened.dem,
            base,
            header_len: opened.header_len,
            payload_len,
            h_0: opened.h_0,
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
        j: u64,
    ) -> Result<[u8; WOTS_N], Error> {
        let mut parent = self.ht_root;
        let mut cert_buf = boxed::zeroed::<SUBTREE_CERT_SIZE>();
        for (idx, &(layer, stride)) in LAYER_STRIDES.iter().enumerate() {
            let t_l = (j / stride) as u32;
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
            let offset = self.base + cert_offset(self.header_len, layer, t_l);
            input.seek(SeekFrom::Start(offset))?;
            read_exact(input, &mut *cert_buf)?;
            let root_l = open_and_verify_subtree_cert(
                &self.dem,
                &self.cm,
                layer,
                t_l,
                &parent,
                &mut cert_buf,
            )?;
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
        if i == 0 {
            input.seek(SeekFrom::Start(self.base + self.header_len))?;
            read_exact_growing(input, expected_len, out)?;
            if first_chunk_hash(out) != self.h_0 {
                return Err(Error::InvalidMessage);
            }
            self.dem.apply_chunk(0, out);
            return Ok(());
        }

        let j = i - 1;
        let expected_root = self.ensure_subtree_root(input, j)?;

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
        let d_i = chunk_digest(&self.cm, i, hdr.salt(), hdr.meta_bytes(), out);
        if !verify_subtree_proof(
            &self.cm,
            WotsAddr::chunk(i),
            &d_i,
            hdr.wots_sig(),
            hdr.auth_path(),
            &expected_root,
        ) {
            return Err(Error::InvalidMessage);
        }
        Dem::apply_chunk_with_key(hdr.body_key(), out);
        Ok(())
    }
}
