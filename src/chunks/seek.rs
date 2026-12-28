//! Verified `O(log n)` seekable chunk access for `DecryptReader` (§6.2.2).
use std::io::{Read, Seek, SeekFrom};

use subtle::ConstantTimeEq;

use super::{ChunkBuf, ChunkMeta, open_chunk_header, read_and_verify_trailer, read_exact_growing};
use crate::{
    Error, Identities, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN,
    dem::{Dem, TreeCipher},
    digest::{TreeDomain, TreePath},
    header::Opened,
    io_util::read_exact,
    layout::{
        CHUNK_HEADER_SIZE, TRAILER_SIZE, body_len, chunk_count, chunk_offset, chunk_size,
        min_frame_len, node_location, padme,
    },
};

/// Verified metadata needed for `O(log n)` seekable chunk reads (§6.2.2).
pub(crate) struct SeekableState {
    cm: [u8; 64],
    dem: Dem,
    tree_cipher: TreeCipher,
    base: u64,
    header_len: u64,
    pub(crate) payload_len: u64,
    path: TreePath,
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
        let (l_trailer, body_root, _) = read_and_verify_trailer(&opened, input)?;
        if l_trailer > MAX_PAYLOAD_LEN {
            return Err(Error::InvalidMessage);
        }
        if l_trailer == 0 && !bool::from(body_root.ct_eq(&TreeDomain::BODY.empty(&opened.cm))) {
            return Err(Error::InvalidMessage);
        }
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
                tree_cipher: TreeCipher::default(),
                base,
                header_len: opened.header_len,
                payload_len: l_trailer,
                path: TreePath::new(body_root),
            },
        ))
    }

    pub(crate) fn read_chunk<R: Read + Seek>(
        &mut self,
        input: &mut R,
        i: u64,
        out: &mut ChunkBuf,
    ) -> Result<(), Error> {
        let expected_len = chunk_size(self.payload_len, i)?;
        let expected_leaf =
            self.path
                .expected_leaf(self.payload_len, i, |base, leaves, _, expected| {
                    let (off, node) =
                        node_location(self.header_len, self.payload_len, base, leaves);
                    input.seek(SeekFrom::Start(self.base + off))?;
                    let mut pair = [[0; 64]; 2];
                    read_exact(input, pair.as_flattened_mut())?;
                    self.tree_cipher.apply_node(&self.dem, node, &mut pair);
                    if !bool::from(TreeDomain::BODY.node(&self.cm, &pair).ct_eq(&expected)) {
                        return Err(Error::InvalidMessage);
                    }
                    Ok(pair)
                })?;

        let n = chunk_count(self.payload_len);
        let offset = self.base + chunk_offset(self.header_len, i);
        input.seek(SeekFrom::Start(offset))?;
        let mut hdr_bytes = [0u8; CHUNK_HEADER_SIZE];
        read_exact(input, &mut hdr_bytes)?;
        let (
            ChunkMeta {
                len: len_i,
                is_final: is_final_i,
            },
            body_key,
        ) = open_chunk_header(&self.dem, &self.cm, i, hdr_bytes)?;
        let expect_final = i == n - 1;
        if len_i as usize != expected_len || is_final_i != expect_final {
            return Err(Error::InvalidMessage);
        }
        read_exact_growing(input, expected_len, out)?;
        let actual_leaf = TreeDomain::BODY.leaf(&self.cm, i, out);
        if !bool::from(actual_leaf.ct_eq(&expected_leaf)) {
            return Err(Error::InvalidMessage);
        }
        Dem::apply_chunk_with_key(&body_key, out);
        Ok(())
    }
}
