//! Flat 16 MiB signed chunks, deterministic padding and multi-chunk trailer (§§5.3–5.4, 6).
use std::{
    collections::VecDeque,
    io::{self, Read, Seek, SeekFrom, Write},
    ops::{Deref, DerefMut},
    sync::mpsc,
};

use subtle::ConstantTimeEq;
use verified_garbage::{aead::aes_gcm::AesGcm, hashes::sha512::Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    CHUNK_SIZE, Error, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, PublicKey, SecretKey,
    dem::Dem,
    digest::batch::next_byte,
    header::{MANIFEST_SIZE, Opened, open_gcm, seal_gcm},
    layout::{
        CHUNK_HEADER_SIZE, TRAILER_SIZE, body_len, chunk_count, chunk_offset, chunk_size,
        min_multi_chunk_frame_len, padding_len,
    },
    signature::ML_DSA_SIGNATURE_SIZE,
    signcryption::{FrameReader, read_exact},
};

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
const MAX_WORKERS: usize = 4;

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

pub(crate) fn seal_chunk_header_with_key(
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

fn open_trailer<'a>(
    dem: &Dem,
    cm: &[u8; 64],
    bytes: &'a mut [u8; TRAILER_SIZE],
) -> Result<(u64, u64, &'a [u8; ML_DSA_SIGNATURE_SIZE]), Error> {
    let key = dem.trailer_key();
    let plain = open_gcm(&key, cm, bytes)?;
    let total = u64::from_be_bytes(plain[..8].try_into().unwrap());
    let payload_len = u64::from_be_bytes(plain[8..16].try_into().unwrap());
    let sig: &[u8; ML_DSA_SIGNATURE_SIZE] = plain[16..].try_into().unwrap();
    Ok((total, payload_len, sig))
}

fn read_and_verify_trailer(
    dem: &Dem,
    cm: &[u8; 64],
    sender: &PublicKey,
    input: &mut impl Read,
) -> Result<(u64, u64), Error> {
    let mut trailer_bytes = Zeroizing::new([0u8; TRAILER_SIZE]);
    read_exact(input, &mut *trailer_bytes)?;
    let (p_trailer, l_trailer, sig_end) = open_trailer(dem, cm, &mut trailer_bytes)?;
    let d_end = trailer_digest(cm, p_trailer, l_trailer);
    sender
        .vk()
        .verify(&d_end, TRAILER_SIG_CTX, sig_end)
        .map_err(|_| Error::InvalidMessage)?;
    Ok((p_trailer, l_trailer))
}

/// Chunk buffer that zeroizes its heap allocation on drop only when holding
/// plaintext (`encrypt` / `decrypt`), skipping volatile wipes for public
/// ciphertext in `authenticate`.
pub(crate) struct ChunkBuf {
    bytes: Vec<u8>,
    sensitive: bool,
}

impl ChunkBuf {
    pub(crate) fn sensitive(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            sensitive: true,
        }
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

/// Grow a zeroizing `Vec<u8>` to `next_len` bytes, zeroizing the old heap
/// allocation on reallocation.
pub(crate) fn grow_zeroizing_vec(buf: &mut Zeroizing<Vec<u8>>, filled: usize, next_len: usize) {
    if buf.capacity() >= next_len {
        buf.resize(next_len, 0);
        return;
    }
    let mut next = Zeroizing::new(Vec::with_capacity(next_len));
    next.extend_from_slice(&buf[..filled]);
    next.resize(next_len, 0);
    *buf = next;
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

/// Fill `buf` with up to `CHUNK_SIZE` bytes (starting from `carry`), growing
/// from 64 KiB up to `CHUNK_SIZE` without leaving unzeroized plaintext copies.
/// If `CHUNK_SIZE` bytes were filled, read one lookahead byte to detect
/// whether more data follows.
pub(crate) fn read_chunk_with_lookahead(
    input: &mut impl Read,
    carry: Option<u8>,
    buf: &mut ChunkBuf,
) -> Result<Option<u8>, Error> {
    buf.clear();
    let mut filled = 0;
    if let Some(byte) = carry {
        grow_zeroizing(buf, 0, buf.capacity().clamp(READ_STEP, CHUNK_SIZE));
        buf[0] = byte;
        filled = 1;
    }
    while filled < CHUNK_SIZE {
        if filled == buf.len() {
            let next_len = if buf.capacity() > filled {
                buf.capacity().min(CHUNK_SIZE)
            } else {
                (filled * 2).clamp(READ_STEP, CHUNK_SIZE)
            };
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
            return Ok(None);
        }
        filled += read;
    }
    buf.truncate(filled);
    next_byte(input).map_err(Error::Io)
}

pub(crate) fn write_padding(output: &mut impl Write, dem: &Dem, padding: u64) -> Result<(), Error> {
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
            buf.fill(0);
            ctr.apply_keystream(&mut buf).unwrap();
            output.write_all(&buf)?;
            seg_rem -= PAD_BUF_SIZE;
        }
        let slice = &mut buf[..seg_rem];
        slice.fill(0);
        ctr.apply_keystream_final(slice);
        output.write_all(slice)?;
        seg += 1;
    }
    Ok(())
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
    if padding == 0 {
        return Ok(());
    }
    let cap = padding.min(PAD_BUF_SIZE as u64) as usize;
    let mut actual = vec![0u8; cap];
    let mut remaining = padding;
    let mut seg = 0u64;
    while remaining > 0 {
        let mut ctr = dem.padding_stream(seg);
        let mut seg_rem = remaining.min(CHUNK_SIZE as u64) as usize;
        remaining -= seg_rem as u64;
        while seg_rem > PAD_BUF_SIZE {
            read_exact(input, &mut actual)?;
            ctr.apply_keystream(&mut actual).unwrap();
            if !is_all_zero_ct(&actual) {
                return Err(Error::InvalidMessage);
            }
            seg_rem -= PAD_BUF_SIZE;
        }
        let slice = &mut actual[..seg_rem];
        read_exact(input, slice)?;
        ctr.apply_keystream_final(slice);
        if !is_all_zero_ct(slice) {
            return Err(Error::InvalidMessage);
        }
        seg += 1;
    }
    Ok(())
}

enum EncryptedHeader {
    Manifest(Box<[u8; MANIFEST_SIZE]>),
    Chunk(Box<[u8; CHUNK_HEADER_SIZE]>),
}

struct EncryptedChunk {
    index: u64,
    header: EncryptedHeader,
    data: ChunkBuf,
}

enum VerifyKind {
    First([u8; 64]),
    Subsequent {
        meta: [u8; CHUNK_META_SIZE],
        hdr: Zeroizing<Vec<u8>>,
        body_key: Zeroizing<[u8; 32]>,
    },
}

struct VerifiedChunk {
    index: u64,
    data: ChunkBuf,
    valid: bool,
}

fn worker_budget() -> usize {
    rayon::current_num_threads().clamp(1, MAX_WORKERS)
}

/// Receive a completed pipeline item without deadlocking if the caller is
/// itself running on a Rayon worker thread (e.g. inside `install` or `par_iter`).
fn recv_item<T>(rx: &mpsc::Receiver<T>) -> T {
    if rayon::current_thread_index().is_none() {
        return rx.recv().expect("chunk worker exited");
    }
    loop {
        match rx.try_recv() {
            Ok(item) => return item,
            Err(mpsc::TryRecvError::Empty) => {
                if !matches!(rayon::yield_now(), Some(rayon::Yield::Executed)) {
                    std::thread::yield_now();
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => panic!("chunk worker exited"),
        }
    }
}

/// Bounded in-order completion queue with reusable chunk buffers.
struct OrderedPipeline<T> {
    rx: mpsc::Receiver<Result<T, Error>>,
    free: Vec<ChunkBuf>,
    pending: VecDeque<Option<T>>,
    max_buffers: usize,
    allocated: usize,
    sensitive: bool,
    in_flight: usize,
    next_index: u64,
}

impl<T> OrderedPipeline<T> {
    fn new(
        rx: mpsc::Receiver<Result<T, Error>>,
        max_buffers: usize,
        initial_allocated: usize,
        sensitive: bool,
    ) -> Self {
        Self {
            rx,
            free: Vec::with_capacity(max_buffers),
            pending: VecDeque::with_capacity(max_buffers),
            max_buffers,
            allocated: initial_allocated,
            sensitive,
            in_flight: 0,
            next_index: 0,
        }
    }

    fn note_spawned(&mut self) {
        self.in_flight += 1;
    }

    fn is_idle(&self) -> bool {
        self.in_flight == 0 && self.pending.is_empty()
    }

    fn store(&mut self, msg: Result<T, Error>, index_of: impl Fn(&T) -> u64) -> Result<(), Error> {
        self.in_flight -= 1;
        let item = msg?;
        let slot = (index_of(&item) - self.next_index) as usize;
        if self.pending.len() <= slot {
            self.pending.resize_with(slot + 1, || None);
        }
        self.pending[slot] = Some(item);
        Ok(())
    }

    fn flush_ready(
        &mut self,
        on_ready: &mut impl FnMut(T) -> Result<ChunkBuf, Error>,
    ) -> Result<(), Error> {
        while matches!(self.pending.front(), Some(Some(_))) {
            let item = self.pending.pop_front().unwrap().unwrap();
            let buf = on_ready(item)?;
            self.free.push(buf);
            self.next_index += 1;
        }
        Ok(())
    }

    fn acquire_buf(
        &mut self,
        index_of: impl Fn(&T) -> u64 + Copy,
        on_ready: &mut impl FnMut(T) -> Result<ChunkBuf, Error>,
    ) -> Result<ChunkBuf, Error> {
        while let Ok(msg) = self.rx.try_recv() {
            self.store(msg, index_of)?;
        }
        self.flush_ready(on_ready)?;
        while self.free.is_empty() && self.allocated == self.max_buffers {
            let msg = recv_item(&self.rx);
            self.store(msg, index_of)?;
            while let Ok(msg) = self.rx.try_recv() {
                self.store(msg, index_of)?;
            }
            self.flush_ready(on_ready)?;
        }
        Ok(self.free.pop().unwrap_or_else(|| {
            self.allocated += 1;
            ChunkBuf::new(Vec::new(), self.sensitive)
        }))
    }

    fn finish(
        &mut self,
        index_of: impl Fn(&T) -> u64 + Copy,
        on_ready: &mut impl FnMut(T) -> Result<ChunkBuf, Error>,
    ) -> Result<(), Error> {
        while self.in_flight > 0 {
            let msg = recv_item(&self.rx);
            self.store(msg, index_of)?;
            self.flush_ready(on_ready)?;
        }
        debug_assert!(self.pending.is_empty());
        self.free.clear();
        Ok(())
    }
}

pub(crate) struct ChunkWriter<'a> {
    pub(crate) sender: &'a SecretKey,
    pub(crate) cm: &'a [u8; 64],
    pub(crate) dem: &'a Dem,
    pub(crate) header_len: u64,
    pub(crate) region: &'a [u8],
}

fn read_next_multi_chunk(
    body: &mut impl Read,
    carry: u8,
    payload_len: &mut u64,
    buf: &mut ChunkBuf,
) -> Result<Option<u8>, Error> {
    let lookahead = read_chunk_with_lookahead(body, Some(carry), buf)?;
    *payload_len = payload_len
        .checked_add(buf.len() as u64)
        .filter(|&total| total <= MAX_PAYLOAD_LEN)
        .ok_or(Error::InvalidLength)?;
    if *payload_len == MAX_PAYLOAD_LEN && lookahead.is_some() {
        return Err(Error::InvalidLength);
    }
    Ok(lookahead)
}

impl ChunkWriter<'_> {
    fn finalize_lengths(
        &self,
        payload_len: u64,
        padded_len: impl FnOnce(u64) -> u64,
    ) -> Result<(u64, u64), Error> {
        let b = body_len(payload_len)?;
        let minimum = self.header_len + b + TRAILER_SIZE as u64;
        let total = padded_len(minimum);
        let pad = padding_len(minimum, total)?;
        Ok((total, pad))
    }

    fn encrypt_subsequent(
        &self,
        index: u64,
        is_final: bool,
        pad: u64,
        data: &mut [u8],
    ) -> Result<Box<[u8; CHUNK_HEADER_SIZE]>, Error> {
        let (hdr_key, body_key) = self.dem.chunk_keys(index);
        Dem::apply_chunk_with_key(&body_key, data);
        let meta = chunk_meta(data.len() as u32, is_final, pad);
        let d_i = chunk_digest(self.cm, index, &meta, data);
        let sig_i = Zeroizing::new(self.sender.sign_bytes(&d_i, CHUNK_SIG_CTX)?);
        Ok(Box::new(seal_chunk_header_with_key(
            &hdr_key, self.cm, index, &meta, &sig_i,
        )))
    }

    fn build_trailer(
        &self,
        total: u64,
        payload_len: u64,
    ) -> Result<Box<[u8; TRAILER_SIZE]>, Error> {
        let d_end = trailer_digest(self.cm, total, payload_len);
        let sig_end = Zeroizing::new(self.sender.sign_bytes(&d_end, TRAILER_SIG_CTX)?);
        Ok(Box::new(seal_trailer(
            self.dem,
            self.cm,
            total,
            payload_len,
            &sig_end,
        )))
    }

    fn write_chunk(
        &self,
        output: &mut (impl Write + ?Sized),
        header: &EncryptedHeader,
        data: &[u8],
    ) -> Result<(), Error> {
        match header {
            EncryptedHeader::Manifest(manifest) => {
                output.write_all(self.cm)?;
                output.write_all(&**manifest)?;
                output.write_all(self.region)?;
            }
            EncryptedHeader::Chunk(hdr) => {
                output.write_all(&**hdr)?;
            }
        }
        output.write_all(data)?;
        Ok(())
    }

    /// Encrypt a multi-chunk message starting with already-read chunk 0 and its
    /// lookahead byte `carry`, then emit trailing padding and signed trailer (§6.1).
    pub(crate) fn write_multi_chunk(
        &self,
        finish_chunk_0: impl Fn(&mut [u8]) -> Result<Box<[u8; MANIFEST_SIZE]>, Error> + Sync,
        padded_len: impl FnOnce(u64) -> u64,
        mut body: impl Read,
        mut carry: u8,
        mut chunk_0: ChunkBuf,
        output: &mut impl Write,
    ) -> Result<(), Error> {
        let workers = worker_budget();
        let (pad, trailer) = if workers == 1 {
            let manifest = finish_chunk_0(&mut chunk_0)?;
            self.write_chunk(output, &EncryptedHeader::Manifest(manifest), &chunk_0)?;
            let mut payload_len = CHUNK_SIZE as u64;
            let mut i = 1u64;
            loop {
                let lookahead =
                    read_next_multi_chunk(&mut body, carry, &mut payload_len, &mut chunk_0)?;
                if let Some(next) = lookahead {
                    let hdr = self.encrypt_subsequent(i, false, 0, &mut chunk_0)?;
                    self.write_chunk(output, &EncryptedHeader::Chunk(hdr), &chunk_0)?;
                    carry = next;
                    i += 1;
                    continue;
                }
                let (total, pad) = self.finalize_lengths(payload_len, padded_len)?;
                let hdr = self.encrypt_subsequent(i, true, pad, &mut chunk_0)?;
                self.write_chunk(output, &EncryptedHeader::Chunk(hdr), &chunk_0)?;
                chunk_0.clear();
                break (pad, self.build_trailer(total, payload_len)?);
            }
        } else {
            // Bounded ordered pipeline: main thread owns all Read/Write while
            // up to `workers + 1` chunk tasks and the trailer task run on Rayon.
            let max_buffers = workers + 1;
            let finish_0 = &finish_chunk_0;
            rayon::in_place_scope(|scope| -> Result<(u64, Box<[u8; TRAILER_SIZE]>), Error> {
                let (tx, rx) = mpsc::channel();
                let mut pipe = OrderedPipeline::new(rx, max_buffers, 1, true);
                let index_of = |chunk: &EncryptedChunk| chunk.index;
                let mut on_ready = |chunk: EncryptedChunk| -> Result<ChunkBuf, Error> {
                    self.write_chunk(output, &chunk.header, &chunk.data)?;
                    Ok(chunk.data)
                };

                // Dispatch chunk 0 immediately so it overlaps with reading chunk 1+.
                pipe.note_spawned();
                let tx0 = tx.clone();
                scope.spawn(move |_| {
                    let result = finish_0(&mut chunk_0).map(|manifest| EncryptedChunk {
                        index: 0,
                        header: EncryptedHeader::Manifest(manifest),
                        data: chunk_0,
                    });
                    let _ = tx0.send(result);
                });

                let mut payload_len = CHUNK_SIZE as u64;
                let mut next_index = 1u64;
                let (pad, trailer_rx) = loop {
                    let mut buf = pipe.acquire_buf(index_of, &mut on_ready)?;
                    let lookahead =
                        read_next_multi_chunk(&mut body, carry, &mut payload_len, &mut buf)?;
                    let index = next_index;
                    next_index += 1;

                    if let Some(next) = lookahead {
                        carry = next;
                        pipe.note_spawned();
                        let tx_i = tx.clone();
                        scope.spawn(move |_| {
                            let result =
                                self.encrypt_subsequent(index, false, 0, &mut buf)
                                    .map(|hdr| EncryptedChunk {
                                        index,
                                        header: EncryptedHeader::Chunk(hdr),
                                        data: buf,
                                    });
                            let _ = tx_i.send(result);
                        });
                    } else {
                        let (total, pad) = self.finalize_lengths(payload_len, padded_len)?;
                        pipe.note_spawned();
                        let tx_last = tx.clone();
                        scope.spawn(move |_| {
                            let result =
                                self.encrypt_subsequent(index, true, pad, &mut buf)
                                    .map(|hdr| EncryptedChunk {
                                        index,
                                        header: EncryptedHeader::Chunk(hdr),
                                        data: buf,
                                    });
                            let _ = tx_last.send(result);
                        });

                        let (trailer_tx, trailer_rx) = mpsc::channel();
                        scope.spawn(move |_| {
                            let _ = trailer_tx.send(self.build_trailer(total, payload_len));
                        });
                        break (pad, trailer_rx);
                    }
                };

                pipe.finish(index_of, &mut on_ready)?;
                let trailer = recv_item(&trailer_rx)?;
                Ok((pad, trailer))
            })?
        };

        write_padding(output, self.dem, pad)?;
        output.write_all(&*trailer)?;
        output.flush()?;
        Ok(())
    }
}

fn verify_chunk(
    opened: &Opened,
    decrypt: bool,
    index: u64,
    kind: &VerifyKind,
    data: &mut [u8],
) -> bool {
    let ok = match kind {
        VerifyKind::First(h_0) => first_chunk_hash(data) == *h_0,
        VerifyKind::Subsequent { meta, hdr, .. } => {
            let sig: &[u8; ML_DSA_SIGNATURE_SIZE] =
                hdr[CHUNK_META_SIZE..CHUNK_HEADER_PLAIN].try_into().unwrap();
            let d_i = chunk_digest(&opened.cm, index, meta, data);
            opened
                .identities
                .sender
                .vk()
                .verify(&d_i, CHUNK_SIG_CTX, sig)
                .is_ok()
        }
    };
    if ok && decrypt && !data.is_empty() {
        match kind {
            VerifyKind::First(_) => opened.dem.apply_chunk(0, data),
            VerifyKind::Subsequent { body_key, .. } => Dem::apply_chunk_with_key(body_key, data),
        }
    }
    ok
}

fn read_subsequent_chunk<R: Read>(
    opened: &Opened,
    stream: &mut FrameReader<R>,
    i: u64,
    l_seen: u64,
    n_seen: u64,
    data: &mut Vec<u8>,
) -> Result<(u32, bool, u64, VerifyKind), Error> {
    let mut hdr = Zeroizing::new(vec![0u8; CHUNK_HEADER_SIZE]);
    read_exact(stream, &mut hdr)?;
    let hdr_arr: &mut [u8; CHUNK_HEADER_SIZE] = (&mut hdr[..]).try_into().unwrap();
    let OpenedChunkHeader {
        meta: meta_bytes,
        body_key,
        ..
    } = open_chunk_header(&opened.dem, &opened.cm, i, hdr_arr)?;
    let meta = *meta_bytes;
    let (len_i, is_final_i, p_i) = parse_chunk_meta(&meta)?;
    if !is_final_i {
        if len_i as usize != CHUNK_SIZE
            || p_i != 0
            || l_seen
                .checked_add(u64::from(len_i))
                .is_none_or(|next| next >= MAX_PAYLOAD_LEN)
        {
            return Err(Error::InvalidMessage);
        }
    } else {
        if len_i == 0 || len_i as usize > CHUNK_SIZE {
            return Err(Error::InvalidMessage);
        }
        let next_l = l_seen
            .checked_add(u64::from(len_i))
            .filter(|&v| v <= MAX_PAYLOAD_LEN)
            .ok_or(Error::InvalidMessage)?;
        let m =
            opened.header_len + next_l + n_seen * CHUNK_HEADER_SIZE as u64 + TRAILER_SIZE as u64;
        if p_i > MAX_MESSAGE_LEN - m {
            return Err(Error::InvalidMessage);
        }
    }

    data.resize(len_i as usize, 0);
    read_exact(stream, data)?;
    let kind = VerifyKind::Subsequent {
        meta,
        hdr,
        body_key,
    };
    Ok((len_i, is_final_i, p_i, kind))
}

/// Verify chunks, padding, trailer (when multi-chunk) and exact frame EOF (§6.2).
/// When `output` is `Some`, decrypts and writes each verified chunk; when `None`,
/// skips AES-CTR payload decryption (§6.2.1).
pub(crate) fn verify_body<R: Read>(
    opened: &Opened,
    stream: &mut FrameReader<R>,
    mut output: Option<&mut dyn Write>,
) -> Result<u64, Error> {
    let decrypt = output.is_some();
    if opened.is_final_0 {
        let mut buf = ChunkBuf::new(vec![0u8; opened.len_0 as usize], decrypt);
        read_exact(stream, &mut buf)?;
        if first_chunk_hash(&buf) != opened.h_0 {
            return Err(Error::InvalidMessage);
        }
        if let Some(out) = output.as_deref_mut()
            && !buf.is_empty()
        {
            opened.dem.apply_chunk(0, &mut buf);
            out.write_all(&buf)?;
        }
        verify_padding(stream, &opened.dem, opened.p_0)?;
        if stream.has_trailing_byte()? {
            return Err(Error::InvalidMessage);
        }
        return Ok(u64::from(opened.len_0));
    }

    let workers = worker_budget();
    let (l_seen, n_seen, p_last) = if workers == 1 {
        let mut buf = ChunkBuf::new(vec![0u8; opened.len_0 as usize], decrypt);
        read_exact(stream, &mut buf)?;
        if !verify_chunk(opened, decrypt, 0, &VerifyKind::First(opened.h_0), &mut buf) {
            return Err(Error::InvalidMessage);
        }
        if let Some(out) = output.as_deref_mut() {
            out.write_all(&buf)?;
        }
        let mut l_seen = u64::from(opened.len_0);
        let mut n_seen = 1u64;
        let mut i = 1u64;
        let p_last = loop {
            let (len_i, is_final_i, p_i, kind) =
                read_subsequent_chunk(opened, stream, i, l_seen, n_seen, &mut buf)?;
            if !verify_chunk(opened, decrypt, i, &kind, &mut buf) {
                return Err(Error::InvalidMessage);
            }
            if let Some(out) = output.as_deref_mut() {
                out.write_all(&buf)?;
            }
            l_seen += u64::from(len_i);
            n_seen += 1;
            if is_final_i {
                break p_i;
            }
            i += 1;
        };
        (l_seen, n_seen, p_last)
    } else {
        // Bounded ordered pipeline: main thread reads chunk headers/ciphertexts
        // and writes verified plaintext strictly in wire order while up to
        // `workers + 1` Rayon tasks verify and decrypt chunks concurrently.
        let max_buffers = workers + 1;
        rayon::in_place_scope(|scope| -> Result<(u64, u64, u64), Error> {
            let (tx, rx) = mpsc::channel();
            let mut pipe = OrderedPipeline::new(rx, max_buffers, 0, decrypt);
            let index_of = |chunk: &VerifiedChunk| chunk.index;
            let mut on_ready = |chunk: VerifiedChunk| -> Result<ChunkBuf, Error> {
                if !chunk.valid {
                    return Err(Error::InvalidMessage);
                }
                if let Some(out) = output.as_deref_mut() {
                    out.write_all(&chunk.data)?;
                }
                Ok(chunk.data)
            };

            let mut l_seen = 0u64;
            let mut n_seen = 0u64;
            let mut i = 0u64;
            let mut final_pad = None;
            let mut deferred_err = None;

            loop {
                let mut buf = pipe.acquire_buf(index_of, &mut on_ready)?;
                if i == 0 {
                    buf.resize(opened.len_0 as usize, 0);
                    read_exact(stream, &mut buf)?;
                    l_seen = u64::from(opened.len_0);
                    n_seen = 1;
                    i = 1;
                    pipe.note_spawned();
                    let tx0 = tx.clone();
                    let kind = VerifyKind::First(opened.h_0);
                    scope.spawn(move |_| {
                        let valid = verify_chunk(opened, decrypt, 0, &kind, &mut buf);
                        let _ = tx0.send(Ok(VerifiedChunk {
                            index: 0,
                            data: buf,
                            valid,
                        }));
                    });
                    continue;
                }

                match read_subsequent_chunk(opened, stream, i, l_seen, n_seen, &mut buf) {
                    Ok((len_i, is_final_i, p_i, kind)) => {
                        let index = i;
                        l_seen += u64::from(len_i);
                        n_seen += 1;
                        i += 1;
                        pipe.note_spawned();
                        let tx_i = tx.clone();
                        scope.spawn(move |_| {
                            let valid = verify_chunk(opened, decrypt, index, &kind, &mut buf);
                            let _ = tx_i.send(Ok(VerifiedChunk {
                                index,
                                data: buf,
                                valid,
                            }));
                        });
                        if is_final_i {
                            final_pad = Some(p_i);
                            break;
                        }
                    }
                    Err(err) => {
                        if pipe.is_idle() {
                            return Err(err);
                        }
                        deferred_err = Some(err);
                        break;
                    }
                }
            }

            pipe.finish(index_of, &mut on_ready)?;
            if let Some(err) = deferred_err {
                return Err(err);
            }
            Ok((l_seen, n_seen, final_pad.unwrap()))
        })?
    };

    let b = l_seen + (n_seen - 1) * CHUNK_HEADER_SIZE as u64;
    let m = opened.header_len + b + TRAILER_SIZE as u64;
    let p_expected = m + p_last;
    verify_padding(stream, &opened.dem, p_last)?;

    let (p_trailer, l_trailer) =
        read_and_verify_trailer(&opened.dem, &opened.cm, &opened.identities.sender, stream)?;
    if l_trailer != l_seen || p_trailer != p_expected || stream.has_trailing_byte()? {
        return Err(Error::InvalidMessage);
    }
    Ok(l_seen)
}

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
        out: &mut [u8],
    ) -> Result<(), Error> {
        let expected_len = self.chunk_len(i)?;
        debug_assert_eq!(out.len(), expected_len);
        let offset = self.base + chunk_offset(self.header_len, i);
        input.seek(SeekFrom::Start(offset))?;
        if i == 0 {
            read_exact(input, out)?;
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
        read_exact(input, out)?;
        let d_i = chunk_digest(&self.cm, i, meta_bytes, out);
        self.sender
            .vk()
            .verify(&d_i, CHUNK_SIG_CTX, sig_i)
            .map_err(|_| Error::InvalidMessage)?;
        Dem::apply_chunk_with_key(&body_key, out);
        Ok(())
    }
}

#[cfg(test)]
#[path = "chunks/properties.rs"]
mod properties;
