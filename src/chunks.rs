//! 16 MiB chunks authenticated by ephemeral WOTS+ hypertrees, RBG padding,
//! and trailer (§§5.3–5.4, 6).
mod pipeline;
mod seek;
mod stream;

use std::{
    io::{self, Read, Write},
    ops::{Deref, DerefMut},
};

use verified_garbage::{aead::aes_gcm::AesGcm, hashes::sha512::Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    CHUNK_SIZE, Error, boxed,
    dem::Dem,
    header::{open_gcm, seal_gcm},
    hypertree::{
        HT_AUTH_SIZE, WOTS_N, WOTS_SIG_SIZE, WotsAddr, truncate_sha512, verify_standalone,
        verify_subtree_proof,
    },
    io_util::{next_byte, read_exact},
    layout::{CHUNK_HEADER_SIZE, TRAILER_SIZE},
};

pub(crate) use seek::SeekableState;
pub(crate) use stream::{encrypt_body, verify_body};

const CHUNK_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:chunk";
const PADDING_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:padding";
const TRAILER_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:trailer";

pub(crate) const CHUNK_META_SIZE: usize = 4 + 1;
const CHUNK_SIG_OFFSET: usize = CHUNK_META_SIZE;
const CHUNK_PATH_OFFSET: usize = CHUNK_SIG_OFFSET + WOTS_SIG_SIZE;
const CHUNK_HEADER_PLAIN: usize = CHUNK_PATH_OFFSET + HT_AUTH_SIZE;
const TRAILER_PLAIN: usize = 8 + 64 + WOTS_SIG_SIZE;
const PAD_BUF_SIZE: usize = 64 * 1024;
const READ_STEP: usize = 64 * 1024;
const MID_STEP: usize = 1024 * 1024;

const _: () = assert!(CHUNK_HEADER_PLAIN == 2_341);
const _: () = assert!(CHUNK_HEADER_PLAIN + AesGcm::TAG_SIZE == CHUNK_HEADER_SIZE);
const _: () = assert!(TRAILER_PLAIN == 2_216);
const _: () = assert!(TRAILER_PLAIN + AesGcm::TAG_SIZE == TRAILER_SIZE);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ChunkMeta {
    pub(super) len: u32,
    pub(super) is_final: bool,
}

impl ChunkMeta {
    pub(super) fn encode(self) -> [u8; CHUNK_META_SIZE] {
        let mut bytes = [0; CHUNK_META_SIZE];
        bytes[..4].copy_from_slice(&self.len.to_be_bytes());
        bytes[4] = u8::from(self.is_final);
        bytes
    }

    fn decode(bytes: &[u8; CHUNK_META_SIZE]) -> Result<Self, Error> {
        let len = u32::from_be_bytes(bytes[..4].try_into().unwrap());
        let is_final = match bytes[4] {
            0 => false,
            1 => true,
            _ => return Err(Error::InvalidMessage),
        };
        Ok(Self { len, is_final })
    }
}

#[cfg(test)]
pub(crate) fn chunk_meta(len: u32, is_final: bool) -> [u8; CHUNK_META_SIZE] {
    ChunkMeta { len, is_final }.encode()
}

pub(crate) fn chunk_digest(
    cm: &[u8; 64],
    i: u64,
    meta: &[u8; CHUNK_META_SIZE],
    ct_i: &[u8],
) -> [u8; WOTS_N] {
    let mut h = Sha512::default();
    h.update(CHUNK_HASH_LABEL);
    h.update(cm);
    h.update(&i.to_be_bytes());
    h.update(meta);
    h.update(ct_i);
    truncate_sha512(h.finalize())
}

fn chunk_aad(cm: &[u8; 64], i: u64) -> [u8; 72] {
    let mut aad = [0; 72];
    aad[..64].copy_from_slice(cm);
    aad[64..].copy_from_slice(&i.to_be_bytes());
    aad
}

fn seal_chunk_header_with_key(
    hdr_key: &[u8; 32],
    cm: &[u8; 64],
    i: u64,
    meta: &[u8; CHUNK_META_SIZE],
    sign_wots: impl FnOnce(&mut [u8; WOTS_SIG_SIZE]),
    auth_path: &[u8; HT_AUTH_SIZE],
) -> Box<[u8; CHUNK_HEADER_SIZE]> {
    let mut bytes = boxed::zeroed::<CHUNK_HEADER_SIZE>();
    bytes[..CHUNK_META_SIZE].copy_from_slice(meta);
    sign_wots(
        (&mut bytes[CHUNK_SIG_OFFSET..CHUNK_PATH_OFFSET])
            .try_into()
            .unwrap(),
    );
    bytes[CHUNK_PATH_OFFSET..CHUNK_HEADER_PLAIN].copy_from_slice(auth_path);
    seal_gcm(hdr_key, &chunk_aad(cm, i), &mut *bytes);
    bytes
}

#[cfg(test)]
pub(crate) fn seal_chunk_header(
    dem: &Dem,
    cm: &[u8; 64],
    i: u64,
    meta: &[u8; CHUNK_META_SIZE],
    wots_sig: &[u8; WOTS_SIG_SIZE],
    auth_path: &[u8; HT_AUTH_SIZE],
) -> Box<[u8; CHUNK_HEADER_SIZE]> {
    let (hdr_key, _) = dem.chunk_keys(i);
    seal_chunk_header_with_key(
        &hdr_key,
        cm,
        i,
        meta,
        |slot| slot.copy_from_slice(wots_sig),
        auth_path,
    )
}

pub(super) struct ParsedChunkHeader {
    plain: Box<[u8; CHUNK_HEADER_SIZE]>,
    meta: ChunkMeta,
    body_key: Zeroizing<[u8; 32]>,
}

impl ParsedChunkHeader {
    pub(super) fn meta(&self) -> ChunkMeta {
        self.meta
    }

    pub(super) fn verify_and_decrypt(
        &self,
        cm: &[u8; 64],
        index: u64,
        expected_root: &[u8; WOTS_N],
        decrypt: bool,
        data: &mut [u8],
    ) -> bool {
        let meta_bytes: &[u8; CHUNK_META_SIZE] = self.plain[..CHUNK_META_SIZE].try_into().unwrap();
        let wots_sig: &[u8; WOTS_SIG_SIZE] = self.plain[CHUNK_SIG_OFFSET..CHUNK_PATH_OFFSET]
            .try_into()
            .unwrap();
        let auth_path: &[u8; HT_AUTH_SIZE] = self.plain[CHUNK_PATH_OFFSET..CHUNK_HEADER_PLAIN]
            .try_into()
            .unwrap();
        let d_i = chunk_digest(cm, index, meta_bytes, data);
        let ok = verify_subtree_proof(
            cm,
            WotsAddr::chunk(index),
            &d_i,
            wots_sig,
            auth_path,
            expected_root,
        );
        if ok && decrypt {
            Dem::apply_chunk_with_key(&self.body_key, data);
        }
        ok
    }
}

fn open_chunk_header(
    dem: &Dem,
    cm: &[u8; 64],
    i: u64,
    mut bytes: Box<[u8; CHUNK_HEADER_SIZE]>,
) -> Result<ParsedChunkHeader, Error> {
    let (hdr_key, body_key) = dem.chunk_keys(i);
    let meta = {
        let plain = open_gcm(&hdr_key, &chunk_aad(cm, i), &mut *bytes)?;
        ChunkMeta::decode(plain[..CHUNK_META_SIZE].try_into().unwrap())?
    };
    Ok(ParsedChunkHeader {
        plain: bytes,
        meta,
        body_key,
    })
}

pub(crate) fn trailer_digest(cm: &[u8; 64], payload_len: u64, h_pad: &[u8; 64]) -> [u8; WOTS_N] {
    let mut h = Sha512::default();
    h.update(TRAILER_HASH_LABEL);
    h.update(cm);
    h.update(&payload_len.to_be_bytes());
    h.update(h_pad);
    truncate_sha512(h.finalize())
}

fn seal_trailer_with(
    dem: &Dem,
    cm: &[u8; 64],
    payload_len: u64,
    h_pad: &[u8; 64],
    sign_wots: impl FnOnce(&mut [u8; WOTS_SIG_SIZE]),
) -> Box<[u8; TRAILER_SIZE]> {
    let key = dem.trailer_key();
    let mut bytes = boxed::zeroed::<TRAILER_SIZE>();
    bytes[..8].copy_from_slice(&payload_len.to_be_bytes());
    bytes[8..72].copy_from_slice(h_pad);
    sign_wots((&mut bytes[72..TRAILER_PLAIN]).try_into().unwrap());
    seal_gcm(&key, cm, &mut *bytes);
    bytes
}

#[cfg(test)]
pub(crate) fn seal_trailer(
    dem: &Dem,
    cm: &[u8; 64],
    payload_len: u64,
    h_pad: &[u8; 64],
    wots_sig: &[u8; WOTS_SIG_SIZE],
) -> Box<[u8; TRAILER_SIZE]> {
    seal_trailer_with(dem, cm, payload_len, h_pad, |slot| {
        slot.copy_from_slice(wots_sig);
    })
}

fn read_and_verify_trailer(
    dem: &Dem,
    cm: &[u8; 64],
    trailer_pk: &[u8; WOTS_N],
    input: &mut impl Read,
) -> Result<(u64, [u8; 64]), Error> {
    let mut trailer_bytes = boxed::zeroed::<TRAILER_SIZE>();
    read_exact(input, &mut *trailer_bytes)?;
    let key = dem.trailer_key();
    let plain = open_gcm(&key, cm, &mut *trailer_bytes)?;
    let l_trailer = u64::from_be_bytes(plain[..8].try_into().unwrap());
    let h_pad: [u8; 64] = plain[8..72].try_into().unwrap();
    let sig_end: &[u8; WOTS_SIG_SIZE] = plain[72..].try_into().unwrap();
    let d_end = trailer_digest(cm, l_trailer, &h_pad);
    if !verify_standalone(cm, WotsAddr::trailer(), &d_end, sig_end, trailer_pk) {
        return Err(Error::InvalidMessage);
    }
    Ok((l_trailer, h_pad))
}

/// Chunk buffer that bulk-zeroizes its heap allocation on drop only when holding
/// plaintext (`encrypt` / `decrypt`), skipping wipes for ciphertext in `authenticate`.
pub(crate) struct ChunkBuf {
    bytes: Vec<u8>,
    sensitive: bool,
}

impl ChunkBuf {
    pub(crate) fn sensitive(bytes: Vec<u8>) -> Self {
        Self::new(bytes, true)
    }

    fn new(bytes: Vec<u8>, sensitive: bool) -> Self {
        Self { bytes, sensitive }
    }
}

impl Deref for ChunkBuf {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

impl DerefMut for ChunkBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.bytes
    }
}

impl Drop for ChunkBuf {
    fn drop(&mut self) {
        if self.sensitive {
            self.bytes.clear();
            self.bytes.zeroize();
        }
    }
}

fn next_buf_len(cap: usize, filled: usize, limit: usize) -> usize {
    if cap > filled {
        cap.min(limit)
    } else if filled < READ_STEP {
        READ_STEP.min(limit)
    } else if filled < MID_STEP {
        MID_STEP.min(limit)
    } else {
        limit
    }
}

fn grow_zeroizing(buf: &mut ChunkBuf, filled: usize, next_len: usize) {
    if buf.capacity() >= next_len {
        buf.resize(next_len, 0);
        return;
    }
    let mut next = ChunkBuf::new(Vec::with_capacity(next_len), buf.sensitive);
    next.extend_from_slice(&buf[..filled]);
    next.resize(next_len, 0);
    *buf = next;
}

fn read_up_to(
    input: &mut impl Read,
    carry: Option<u8>,
    limit: usize,
    buf: &mut ChunkBuf,
) -> Result<bool, Error> {
    if buf.len() > limit {
        buf.truncate(limit);
    }
    let mut filled = 0;
    if let Some(byte) = carry {
        if buf.is_empty() {
            grow_zeroizing(buf, 0, next_buf_len(buf.capacity(), 0, limit));
        }
        buf[0] = byte;
        filled = 1;
    }
    while filled < limit {
        if filled == buf.len() {
            let next_len = next_buf_len(buf.capacity(), filled, limit);
            grow_zeroizing(buf, filled, next_len);
        }
        let read = loop {
            match input.read(&mut buf[filled..]) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    buf.truncate(filled);
                    return Err(Error::Io(e));
                }
            }
        };
        if read == 0 {
            buf.truncate(filled);
            return Ok(false);
        }
        filled += read;
    }
    buf.truncate(filled);
    Ok(true)
}

fn read_chunk_with_lookahead(
    input: &mut impl Read,
    carry: Option<u8>,
    buf: &mut ChunkBuf,
) -> Result<Option<u8>, Error> {
    if !read_up_to(input, carry, CHUNK_SIZE, buf)? {
        return Ok(None);
    }
    next_byte(input).map_err(Error::Io)
}

fn read_exact_growing(input: &mut impl Read, len: usize, buf: &mut ChunkBuf) -> Result<(), Error> {
    if !read_up_to(input, None, len, buf)? {
        return Err(Error::InvalidMessage);
    }
    Ok(())
}

pub(crate) fn padding_hasher(cm: &[u8; 64]) -> Sha512 {
    let mut h = Sha512::default();
    h.update(PADDING_HASH_LABEL);
    h.update(cm);
    h
}

pub(crate) fn write_padding(
    output: &mut impl Write,
    cm: &[u8; 64],
    padding: u64,
) -> Result<[u8; 64], Error> {
    let mut h = padding_hasher(cm);
    if padding == 0 {
        return Ok(h.finalize());
    }
    let mut buf = vec![0u8; padding.min(PAD_BUF_SIZE as u64) as usize];
    let mut remaining = padding;
    while remaining > 0 {
        let n = remaining.min(buf.len() as u64) as usize;
        let slice = &mut buf[..n];
        getrandom::fill(slice).map_err(|_| Error::Randomness)?;
        h.update(slice);
        output.write_all(slice)?;
        remaining -= n as u64;
    }
    Ok(h.finalize())
}

pub(crate) fn hash_padding(
    input: &mut impl Read,
    cm: &[u8; 64],
    padding: u64,
) -> Result<[u8; 64], Error> {
    let mut h = padding_hasher(cm);
    if padding == 0 {
        return Ok(h.finalize());
    }
    let mut buf = vec![0u8; padding.min(PAD_BUF_SIZE as u64) as usize];
    let mut remaining = padding;
    while remaining > 0 {
        let n = remaining.min(buf.len() as u64) as usize;
        let slice = &mut buf[..n];
        read_exact(input, slice)?;
        h.update(slice);
        remaining -= n as u64;
    }
    Ok(h.finalize())
}

#[cfg(test)]
#[path = "chunks/properties.rs"]
mod properties;
