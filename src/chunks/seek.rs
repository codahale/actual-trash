//! Verified `O(1)` seekable chunk access for `DecryptReader` (§6.2.2).
use std::io::{Read, Seek, SeekFrom};

use zeroize::Zeroizing;

use super::{
    ChunkBuf, OpenedChunkHeader, chunk_digest, first_chunk_hash, open_chunk_header,
    parse_chunk_meta, read_and_verify_trailer, read_exact_growing,
};
use crate::{
    CHUNK_SIZE, Error, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN,
    dem::Dem,
    header::Opened,
    hypertree::{WOTS_N, open_and_verify_subtree_cert, verify_subtree_proof},
    io_util::read_exact,
    layout::{
        CHUNK_HEADER_SIZE, SUBTREE_CERT_SIZE, TRAILER_SIZE, body_len, cert_offset, chunk_count,
        chunk_hdr_offset, chunk_size, min_multi_chunk_frame_len,
    },
};

/// Verified metadata needed for `O(1)` seekable chunk reads (§6.2.2).
pub(crate) struct SeekableState {
    cm: [u8; 64],
    dem: Dem,
    base: u64,
    header_len: u64,
    pub(crate) payload_len: u64,
    pub(super) padding_len: u64,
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
                read_and_verify_trailer(&opened.dem, &opened.cm, &opened.trailer_pk, input)?;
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
            base,
            header_len: opened.header_len,
            payload_len,
            padding_len: pad,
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
        let targets = [(j / 262_144) as u32, (j / 4_096) as u32, (j / 64) as u32];
        let mut parent = self.ht_root;
        let mut cert_buf = Zeroizing::new([0u8; SUBTREE_CERT_SIZE]);
        for (idx, &t_l) in targets.iter().enumerate() {
            let layer = (idx + 1) as u8;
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
        let mut hdr_bytes = Zeroizing::new([0u8; CHUNK_HEADER_SIZE]);
        read_exact(input, &mut *hdr_bytes)?;
        let OpenedChunkHeader {
            meta: meta_bytes,
            salt,
            wots_sig,
            auth_path,
            body_key,
        } = open_chunk_header(&self.dem, &self.cm, i, &mut hdr_bytes)?;
        let (len_i, is_final_i, p_i) = parse_chunk_meta(meta_bytes)?;
        let expect_final = i == n - 1;
        let expect_pad = if expect_final { self.padding_len } else { 0 };
        if len_i as usize != expected_len || is_final_i != expect_final || p_i != expect_pad {
            return Err(Error::InvalidMessage);
        }
        read_exact_growing(input, expected_len, out)?;
        let d_i = chunk_digest(&self.cm, i, salt, meta_bytes, out);
        let t_3 = (j / 64) as u32;
        let leaf = (j % 64) as u8;
        if !verify_subtree_proof(
            &self.cm,
            3,
            t_3,
            leaf,
            &d_i,
            wots_sig,
            auth_path,
            &expected_root,
        ) {
            return Err(Error::InvalidMessage);
        }
        Dem::apply_chunk_with_key(&body_key, out);
        Ok(())
    }
}
