//! 1 MiB chunks interleaved with inline postorder Merkle tree nodes, RBG padding,
//! and EOF `ML-DSA-87` trailer (§§5.3, 6).
mod pipeline;
pub(crate) mod reader;
mod seek;
mod stream;

use std::{
    io::{self, Read, Write},
    ops::{Deref, DerefMut},
};

use verified_garbage::{aead::aes_gcm::AesGcm, hashes::sha512::Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    CHUNK_SIZE, Error, Identity, MAX_PAYLOAD_LEN, boxed,
    dem::Dem,
    digest::Hash,
    header::{Opened, open_gcm, seal_gcm},
    io_util::{next_byte, read_exact},
    keys::{MLDSA_SIGNATURE_SIZE, verify_bytes},
    layout::{CHUNK_HEADER_SIZE, TRAILER_SIZE},
};

pub(crate) use seek::SeekableState;
pub(crate) use stream::{BodyContext, encrypt_body, verify_body};

const PADDING_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:padding";
pub(crate) const MESSAGE_SIG_CTX: &[u8] = b"actual-trash-v1 sig:message";

pub(crate) const CHUNK_META_SIZE: usize = 4 + 1;
const TRAILER_PLAIN: usize = 8 + 64 + 64 + MLDSA_SIGNATURE_SIZE;
pub(crate) const MESSAGE_SIGN_MSG_SIZE: usize = 64 + 64 + 2 + 64 + 8 + 64 + 64;
const PAD_BUF_SIZE: usize = 64 * 1024;
const READ_STEP: usize = 64 * 1024;

const _: () = assert!(CHUNK_META_SIZE + AesGcm::TAG_SIZE == CHUNK_HEADER_SIZE);
const _: () = assert!(TRAILER_PLAIN == 4_763);
const _: () = assert!(TRAILER_PLAIN + AesGcm::TAG_SIZE == TRAILER_SIZE);
const _: () = assert!(MESSAGE_SIGN_MSG_SIZE == 330);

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

    fn decode(i: u64, bytes: &[u8; CHUNK_META_SIZE]) -> Result<Self, Error> {
        let len = u32::from_be_bytes(bytes[..4].try_into().unwrap());
        let is_final = match bytes[4] {
            0 if len as usize == CHUNK_SIZE => false,
            1 if len as usize <= CHUNK_SIZE && (i == 0 || len > 0) => true,
            _ => return Err(Error::InvalidMessage),
        };
        Ok(Self { len, is_final })
    }

    // Only the final chunk can exhaust the payload limit.
    fn end_offset(self, start: u64) -> Option<u64> {
        let end = start.checked_add(u64::from(self.len))?;
        (end < MAX_PAYLOAD_LEN || (self.is_final && end == MAX_PAYLOAD_LEN)).then_some(end)
    }
}

#[cfg(test)]
pub(crate) fn chunk_meta(len: u32, is_final: bool) -> [u8; CHUNK_META_SIZE] {
    ChunkMeta { len, is_final }.encode()
}

pub(crate) fn message_sign_message(
    cm: &[u8; 64],
    id_s: &[u8; 64],
    s: u16,
    h_r: &[u8; 64],
    payload_len: u64,
    body_root: &Hash,
    h_pad: &[u8; 64],
) -> [u8; MESSAGE_SIGN_MSG_SIZE] {
    let mut msg = [0u8; MESSAGE_SIGN_MSG_SIZE];
    msg[..64].copy_from_slice(cm);
    msg[64..128].copy_from_slice(id_s);
    msg[128..130].copy_from_slice(&s.to_be_bytes());
    msg[130..194].copy_from_slice(h_r);
    msg[194..202].copy_from_slice(&payload_len.to_be_bytes());
    msg[202..266].copy_from_slice(body_root);
    msg[266..330].copy_from_slice(h_pad);
    msg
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
) -> [u8; CHUNK_HEADER_SIZE] {
    let mut bytes = [0u8; CHUNK_HEADER_SIZE];
    bytes[..CHUNK_META_SIZE].copy_from_slice(meta);
    seal_gcm(hdr_key, &chunk_aad(cm, i), &mut bytes);
    bytes
}

#[cfg(test)]
pub(crate) fn seal_chunk_header(
    dem: &Dem,
    cm: &[u8; 64],
    i: u64,
    meta: &[u8; CHUNK_META_SIZE],
) -> [u8; CHUNK_HEADER_SIZE] {
    let (hdr_key, _) = dem.chunk_keys(i);
    seal_chunk_header_with_key(&hdr_key, cm, i, meta)
}

fn read_chunk_header(
    input: &mut impl Read,
    dem: &Dem,
    cm: &[u8; 64],
    i: u64,
) -> Result<(ChunkMeta, Zeroizing<[u8; 32]>), Error> {
    let mut bytes = [0; CHUNK_HEADER_SIZE];
    read_exact(input, &mut bytes)?;
    let (hdr_key, body_key) = dem.chunk_keys(i);
    let plain = open_gcm(&hdr_key, &chunk_aad(cm, i), &mut bytes)?;
    let meta = ChunkMeta::decode(i, plain.try_into().unwrap())?;
    Ok((meta, body_key))
}

pub(crate) fn seal_trailer(
    dem: &Dem,
    cm: &[u8; 64],
    payload_len: u64,
    body_root: &Hash,
    h_pad: &[u8; 64],
    sig: &[u8; MLDSA_SIGNATURE_SIZE],
) -> Box<[u8; TRAILER_SIZE]> {
    let key = dem.trailer_key();
    let mut bytes = boxed::zeroed::<TRAILER_SIZE>();
    bytes[..8].copy_from_slice(&payload_len.to_be_bytes());
    bytes[8..72].copy_from_slice(body_root);
    bytes[72..136].copy_from_slice(h_pad);
    bytes[136..TRAILER_PLAIN].copy_from_slice(sig);
    seal_gcm(&key, cm, &mut *bytes);
    bytes
}

fn read_and_verify_trailer(
    opened: &Opened,
    input: &mut impl Read,
) -> Result<(u64, Hash, [u8; 64]), Error> {
    let mut trailer_bytes = boxed::zeroed::<TRAILER_SIZE>();
    read_exact(input, &mut *trailer_bytes)?;
    let key = opened.dem.trailer_key();
    let plain = open_gcm(&key, &opened.cm, &mut *trailer_bytes)?;
    let l_trailer = u64::from_be_bytes(plain[..8].try_into().unwrap());
    let body_root: Hash = plain[8..72].try_into().unwrap();
    let h_pad: [u8; 64] = plain[72..136].try_into().unwrap();
    let sig_end: &[u8; MLDSA_SIGNATURE_SIZE] = plain[136..].try_into().unwrap();
    let sender_id = Identity::from_verifying_key(&opened.identities.sender);
    let msg = message_sign_message(
        &opened.cm,
        sender_id.as_bytes(),
        opened.padded_recipient_count,
        &opened.region_digest,
        l_trailer,
        &body_root,
        &h_pad,
    );
    verify_bytes(&opened.identities.sender, &msg, MESSAGE_SIG_CTX, sig_end)
        .map_err(|_| Error::InvalidMessage)?;
    Ok((l_trailer, body_root, h_pad))
}

/// Chunk buffer that bulk-zeroizes its heap allocation on drop only when holding
/// plaintext (`encrypt` / `decrypt`), skipping wipes for ciphertext in `authenticate`.
pub(crate) struct ChunkBuf {
    bytes: Vec<u8>,
    sensitive: bool,
}

impl ChunkBuf {
    #[cfg(test)]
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
