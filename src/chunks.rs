//! Flat 16 MiB signed chunks, deterministic padding and multi-chunk trailer (§§5.3–5.4, 6).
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
    CHUNK_SIZE, Error, PublicKey,
    dem::Dem,
    header::{open_gcm, seal_gcm},
    io_util::{next_byte, read_exact},
    layout::{CHUNK_HEADER_SIZE, TRAILER_SIZE},
    signature::ML_DSA_SIGNATURE_SIZE,
};

pub(crate) use seek::SeekableState;
pub(crate) use stream::{EncryptParams, encrypt_body, verify_body};

const FIRST_CHUNK_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:chunks:first";
const NEXT_CHUNK_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:chunks:next";
const TRAILER_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:trailer";
const CHUNK_SIG_CTX: &[u8] = b"actual-trash-v1 sig:chunk";
const TRAILER_SIG_CTX: &[u8] = b"actual-trash-v1 sig:trailer";

pub(crate) const CHUNK_META_SIZE: usize = 4 + 1 + 8;
const CHUNK_HEADER_PLAIN: usize = CHUNK_META_SIZE + ML_DSA_SIGNATURE_SIZE;
const TRAILER_PLAIN: usize = 8 + 8 + ML_DSA_SIGNATURE_SIZE;
const PAD_BUF_SIZE: usize = 64 * 1024;
const READ_STEP: usize = 64 * 1024;
const MID_STEP: usize = 1024 * 1024;

const _: () = assert!(CHUNK_HEADER_PLAIN + AesGcm::TAG_SIZE == CHUNK_HEADER_SIZE);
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
    meta: &[u8; CHUNK_META_SIZE],
    ct_i: &[u8],
) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(NEXT_CHUNK_HASH_LABEL);
    h.update(cm);
    h.update(&i.to_be_bytes());
    h.update(meta);
    h.update(ct_i);
    h.finalize()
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
    sig: &[u8; ML_DSA_SIGNATURE_SIZE],
) -> [u8; CHUNK_HEADER_SIZE] {
    let mut bytes = [0; CHUNK_HEADER_SIZE];
    bytes[..CHUNK_META_SIZE].copy_from_slice(meta);
    bytes[CHUNK_META_SIZE..CHUNK_HEADER_PLAIN].copy_from_slice(sig);
    seal_gcm(hdr_key, &chunk_aad(cm, i), &mut bytes);
    bytes
}

#[cfg(test)]
pub(crate) fn seal_chunk_header(
    dem: &Dem,
    cm: &[u8; 64],
    i: u64,
    meta: &[u8; CHUNK_META_SIZE],
    sig: &[u8; ML_DSA_SIGNATURE_SIZE],
) -> [u8; CHUNK_HEADER_SIZE] {
    let (hdr_key, _) = dem.chunk_keys(i);
    seal_chunk_header_with_key(&hdr_key, cm, i, meta, sig)
}

struct OpenedChunkHeader<'a> {
    meta: &'a [u8; CHUNK_META_SIZE],
    sig: &'a [u8; ML_DSA_SIGNATURE_SIZE],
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
    let (meta, sig) = plain.split_first_chunk::<CHUNK_META_SIZE>().unwrap();
    Ok(OpenedChunkHeader {
        meta,
        sig: sig.try_into().unwrap(),
        body_key,
    })
}

pub(crate) fn trailer_digest(cm: &[u8; 64], total: u64, payload_len: u64) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(TRAILER_HASH_LABEL);
    h.update(cm);
    h.update(&total.to_be_bytes());
    h.update(&payload_len.to_be_bytes());
    h.finalize()
}

pub(crate) fn seal_trailer(
    dem: &Dem,
    cm: &[u8; 64],
    total: u64,
    payload_len: u64,
    sig: &[u8; ML_DSA_SIGNATURE_SIZE],
) -> [u8; TRAILER_SIZE] {
    let key = dem.trailer_key();
    let mut bytes = [0; TRAILER_SIZE];
    bytes[..8].copy_from_slice(&total.to_be_bytes());
    bytes[8..16].copy_from_slice(&payload_len.to_be_bytes());
    bytes[16..TRAILER_PLAIN].copy_from_slice(sig);
    seal_gcm(&key, cm, &mut bytes);
    bytes
}

fn read_and_verify_trailer(
    dem: &Dem,
    cm: &[u8; 64],
    sender: &PublicKey,
    input: &mut impl Read,
) -> Result<(u64, u64), Error> {
    let mut trailer_bytes = Zeroizing::new([0u8; TRAILER_SIZE]);
    read_exact(input, &mut *trailer_bytes)?;
    let key = dem.trailer_key();
    let plain = open_gcm(&key, cm, &mut *trailer_bytes)?;
    let p_trailer = u64::from_be_bytes(plain[..8].try_into().unwrap());
    let l_trailer = u64::from_be_bytes(plain[8..16].try_into().unwrap());
    let sig_end: &[u8; ML_DSA_SIGNATURE_SIZE] = plain[16..].try_into().unwrap();
    let d_end = trailer_digest(cm, p_trailer, l_trailer);
    sender
        .vk()
        .verify(&d_end, TRAILER_SIG_CTX, sig_end)
        .map_err(|_| Error::InvalidMessage)?;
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
            // Clearing first moves the whole allocation into spare capacity,
            // where `Vec::zeroize` wipes it with a single bulk `write_bytes`.
            self.bytes.clear();
            self.bytes.zeroize();
        }
    }
}

// Grow in three steps (64 KiB -> 1 MiB -> target) to keep small/truncated reads
// tiny while avoiding the ~16 MiB peak-RSS and copy overhead of 2x doubling.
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

/// Grow `buf` to `next_len` bytes, zeroizing the old heap allocation on reallocation.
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

/// Read up to `limit` bytes (retaining existing buffer capacity without redundant
/// zero-fills on reuse). Returns `true` if `limit` bytes were read, `false` on EOF.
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
