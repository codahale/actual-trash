//! 16 MiB chunks authenticated by ephemeral WOTS+ hypertrees, deterministic padding,
//! and multi-chunk trailer (§§5.3–5.4, 6).
mod pipeline;
mod seek;
mod stream;

use std::{
    io::{self, Read, Write},
    ops::{Deref, DerefMut},
};

use subtle::ConstantTimeEq;
use verified_garbage::{aead::aes_gcm::AesGcm, hashes::sha512::Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    CHUNK_SIZE, Error,
    dem::Dem,
    header::{open_gcm, seal_gcm},
    hypertree::{
        HT_AUTH_SIZE, TRAILER_LAYER, WOTS_N, WOTS_SIG_SIZE, truncate_sha512, verify_standalone,
    },
    io_util::{next_byte, read_exact},
    layout::{CHUNK_HEADER_SIZE, TRAILER_SIZE},
};

pub(crate) use seek::SeekableState;
pub(crate) use stream::{EncryptParams, encrypt_body, verify_body};

const FIRST_CHUNK_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:chunks:first";
const NEXT_CHUNK_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:chunks:next";
const TRAILER_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:trailer";

pub(crate) const CHUNK_META_SIZE: usize = 4 + 1 + 8;
pub(crate) const CHUNK_SALT_SIZE: usize = 32;
const CHUNK_HEADER_PLAIN: usize = CHUNK_META_SIZE + CHUNK_SALT_SIZE + WOTS_SIG_SIZE + HT_AUTH_SIZE;
const TRAILER_PLAIN: usize = 8 + 8 + WOTS_SIG_SIZE;
const PAD_BUF_SIZE: usize = 64 * 1024;
const READ_STEP: usize = 64 * 1024;
const MID_STEP: usize = 1024 * 1024;

const _: () = assert!(CHUNK_HEADER_PLAIN == 2_381);
const _: () = assert!(CHUNK_HEADER_PLAIN + AesGcm::TAG_SIZE == CHUNK_HEADER_SIZE);
const _: () = assert!(TRAILER_PLAIN == 2_160);
const _: () = assert!(TRAILER_PLAIN + AesGcm::TAG_SIZE == TRAILER_SIZE);
const _: () = assert!(CHUNK_SIZE.is_multiple_of(PAD_BUF_SIZE));
const _: () = assert!(PAD_BUF_SIZE.is_multiple_of(16));

pub(crate) fn first_chunk_hash(ct_0: &[u8]) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(FIRST_CHUNK_HASH_LABEL);
    h.update(ct_0);
    h.finalize()
}

pub(crate) fn empty_chunk_hash() -> [u8; 64] {
    first_chunk_hash(&[])
}

pub(crate) fn chunk_meta(len: u32, is_final: bool, p_if_final: u64) -> [u8; CHUNK_META_SIZE] {
    let mut bytes = [0; CHUNK_META_SIZE];
    bytes[..4].copy_from_slice(&len.to_be_bytes());
    bytes[4] = u8::from(is_final);
    bytes[5..13].copy_from_slice(&p_if_final.to_be_bytes());
    bytes
}

fn parse_chunk_meta(bytes: &[u8; CHUNK_META_SIZE]) -> Result<(u32, bool, u64), Error> {
    let len = u32::from_be_bytes(bytes[..4].try_into().unwrap());
    let is_final = match bytes[4] {
        0 => false,
        1 => true,
        _ => return Err(Error::InvalidMessage),
    };
    let pad = u64::from_be_bytes(bytes[5..13].try_into().unwrap());
    Ok((len, is_final, pad))
}

pub(crate) fn chunk_digest(
    cm: &[u8; 64],
    i: u64,
    salt: &[u8; CHUNK_SALT_SIZE],
    meta: &[u8; CHUNK_META_SIZE],
    ct_i: &[u8],
) -> [u8; WOTS_N] {
    let mut h = Sha512::default();
    h.update(NEXT_CHUNK_HASH_LABEL);
    h.update(cm);
    h.update(&i.to_be_bytes());
    h.update(salt);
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
    salt: &[u8; CHUNK_SALT_SIZE],
    wots_sig: &[u8; WOTS_SIG_SIZE],
    auth_path: &[u8; HT_AUTH_SIZE],
) -> [u8; CHUNK_HEADER_SIZE] {
    let mut bytes = [0; CHUNK_HEADER_SIZE];
    let mut off = 0;
    bytes[off..off + CHUNK_META_SIZE].copy_from_slice(meta);
    off += CHUNK_META_SIZE;
    bytes[off..off + CHUNK_SALT_SIZE].copy_from_slice(salt);
    off += CHUNK_SALT_SIZE;
    bytes[off..off + WOTS_SIG_SIZE].copy_from_slice(wots_sig);
    off += WOTS_SIG_SIZE;
    bytes[off..off + HT_AUTH_SIZE].copy_from_slice(auth_path);
    seal_gcm(hdr_key, &chunk_aad(cm, i), &mut bytes);
    bytes
}

#[cfg(test)]
pub(crate) fn seal_chunk_header(
    dem: &Dem,
    cm: &[u8; 64],
    i: u64,
    meta: &[u8; CHUNK_META_SIZE],
    salt: &[u8; CHUNK_SALT_SIZE],
    wots_sig: &[u8; WOTS_SIG_SIZE],
    auth_path: &[u8; HT_AUTH_SIZE],
) -> [u8; CHUNK_HEADER_SIZE] {
    let (hdr_key, _) = dem.chunk_keys(i);
    seal_chunk_header_with_key(&hdr_key, cm, i, meta, salt, wots_sig, auth_path)
}

struct OpenedChunkHeader<'a> {
    meta: &'a [u8; CHUNK_META_SIZE],
    salt: &'a [u8; CHUNK_SALT_SIZE],
    wots_sig: &'a [u8; WOTS_SIG_SIZE],
    auth_path: &'a [u8; HT_AUTH_SIZE],
    body_key: Zeroizing<[u8; 32]>,
}

fn open_chunk_header<'a>(
    dem: &Dem,
    cm: &[u8; 64],
    i: u64,
    bytes: &'a mut [u8; CHUNK_HEADER_SIZE],
) -> Result<OpenedChunkHeader<'a>, Error> {
    let (hdr_key, body_key) = dem.chunk_keys(i);
    let plain = open_gcm(&hdr_key, &chunk_aad(cm, i), bytes)?;
    let (meta, rest) = plain.split_first_chunk::<CHUNK_META_SIZE>().unwrap();
    let (salt, rest) = rest.split_first_chunk::<CHUNK_SALT_SIZE>().unwrap();
    let (wots_sig, rest) = rest.split_first_chunk::<WOTS_SIG_SIZE>().unwrap();
    let auth_path: &[u8; HT_AUTH_SIZE] = rest.try_into().unwrap();
    Ok(OpenedChunkHeader {
        meta,
        salt,
        wots_sig,
        auth_path,
        body_key,
    })
}

pub(crate) fn trailer_digest(cm: &[u8; 64], total: u64, payload_len: u64) -> [u8; WOTS_N] {
    let mut h = Sha512::default();
    h.update(TRAILER_HASH_LABEL);
    h.update(cm);
    h.update(&total.to_be_bytes());
    h.update(&payload_len.to_be_bytes());
    truncate_sha512(h.finalize())
}

pub(crate) fn seal_trailer(
    dem: &Dem,
    cm: &[u8; 64],
    total: u64,
    payload_len: u64,
    wots_sig: &[u8; WOTS_SIG_SIZE],
) -> [u8; TRAILER_SIZE] {
    let key = dem.trailer_key();
    let mut bytes = [0; TRAILER_SIZE];
    bytes[..8].copy_from_slice(&total.to_be_bytes());
    bytes[8..16].copy_from_slice(&payload_len.to_be_bytes());
    bytes[16..TRAILER_PLAIN].copy_from_slice(wots_sig);
    seal_gcm(&key, cm, &mut bytes);
    bytes
}

fn read_and_verify_trailer(
    dem: &Dem,
    cm: &[u8; 64],
    trailer_pk: &[u8; WOTS_N],
    input: &mut impl Read,
) -> Result<(u64, u64), Error> {
    let mut trailer_bytes = Zeroizing::new([0u8; TRAILER_SIZE]);
    read_exact(input, &mut *trailer_bytes)?;
    let key = dem.trailer_key();
    let plain = open_gcm(&key, cm, &mut *trailer_bytes)?;
    let p_trailer = u64::from_be_bytes(plain[..8].try_into().unwrap());
    let l_trailer = u64::from_be_bytes(plain[8..16].try_into().unwrap());
    let sig_end: &[u8; WOTS_SIG_SIZE] = plain[16..].try_into().unwrap();
    let d_end = trailer_digest(cm, p_trailer, l_trailer);
    if !verify_standalone(cm, TRAILER_LAYER, 0, 0, &d_end, sig_end, trailer_pk) {
        return Err(Error::InvalidMessage);
    }
    Ok((p_trailer, l_trailer))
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

fn for_each_padding_block(
    dem: &Dem,
    padding: u64,
    mut before: impl FnMut(&mut [u8]) -> Result<(), Error>,
    mut after: impl FnMut(&[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    if padding == 0 {
        return Ok(());
    }
    let mut buf = vec![0u8; padding.min(PAD_BUF_SIZE as u64) as usize];
    let mut remaining = padding;
    let mut seg = 0u64;
    while remaining > 0 {
        let mut ctr = dem.padding_stream(seg);
        let mut seg_rem = remaining.min(CHUNK_SIZE as u64) as usize;
        remaining -= seg_rem as u64;
        while seg_rem > PAD_BUF_SIZE {
            before(&mut buf)?;
            ctr.apply_keystream(&mut buf).unwrap();
            after(&buf)?;
            seg_rem -= PAD_BUF_SIZE;
        }
        let slice = &mut buf[..seg_rem];
        before(slice)?;
        ctr.apply_keystream_final(slice);
        after(slice)?;
        seg += 1;
    }
    Ok(())
}

pub(crate) fn write_padding(output: &mut impl Write, dem: &Dem, padding: u64) -> Result<(), Error> {
    for_each_padding_block(
        dem,
        padding,
        |slice| {
            slice.fill(0);
            Ok(())
        },
        |slice| Ok(output.write_all(slice)?),
    )
}

fn is_all_zero_ct(bytes: &[u8]) -> bool {
    let (chunks, tail) = bytes.as_chunks::<8>();
    let mut acc = chunks
        .iter()
        .fold(0u64, |acc, chunk| acc | u64::from_ne_bytes(*chunk));
    acc |= u64::from(tail.iter().fold(0u8, |acc, &b| acc | b));
    bool::from(acc.ct_eq(&0))
}

pub(crate) fn verify_padding(input: &mut impl Read, dem: &Dem, padding: u64) -> Result<(), Error> {
    for_each_padding_block(
        dem,
        padding,
        |slice| read_exact(input, slice),
        |slice| {
            if !is_all_zero_ct(slice) {
                return Err(Error::InvalidMessage);
            }
            Ok(())
        },
    )
}

#[cfg(test)]
#[path = "chunks/properties.rs"]
mod properties;
