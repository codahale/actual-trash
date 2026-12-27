//! Streaming single-chunk and multi-chunk encryption, authentication, and decryption (§§6.1–6.2).
use std::{
    io::{Read, Write},
    sync::Arc,
};

use zeroize::Zeroizing;

use super::{
    CHUNK_SALT_SIZE, ChunkBuf, ChunkMeta, ParsedChunkHeader, chunk_digest, first_chunk_hash,
    open_chunk_header,
    pipeline::{Pipeline, worker_budget},
    read_and_verify_trailer, read_chunk_with_lookahead, read_exact_growing,
    seal_chunk_header_with_key, seal_trailer_with, trailer_digest, verify_padding, write_padding,
};
use crate::{
    CHUNK_SIZE, Error, MAX_PAYLOAD_LEN, boxed,
    dem::Dem,
    header::{Chunk0Summary, MANIFEST_SIZE, Opened, Region},
    hypertree::{
        HypertreeSigner, Subtree, WOTS_N, WotsAddr, open_and_verify_subtree_cert, pub_seed_of,
        verify_subtree_proof, wots_sign_into,
    },
    io_util::read_exact,
    layout::{
        CHUNK_HEADER_SIZE, LAYER_STRIDES, SUBTREE_CERT_SIZE, TRAILER_SIZE, body_len, padding_len,
    },
    signcryption::FrameReader,
};

type ManifestSealer<'a> =
    &'a (dyn Fn(Chunk0Summary) -> Result<Box<[u8; MANIFEST_SIZE]>, Error> + Sync);

pub(crate) struct EncryptParams<'a> {
    pub(crate) cm: &'a [u8; 64],
    pub(crate) dem: &'a Dem,
    pub(crate) header_len: u64,
    pub(crate) region: &'a Region,
    pub(crate) seal_manifest: ManifestSealer<'a>,
}

enum EncryptedHeader {
    Manifest(Box<[u8; MANIFEST_SIZE]>),
    Chunk {
        certs: Vec<[u8; SUBTREE_CERT_SIZE]>,
        hdr: Box<[u8; CHUNK_HEADER_SIZE]>,
    },
}

struct EncryptedChunk {
    header: EncryptedHeader,
    data: ChunkBuf,
}

struct SubseqChunk {
    index: u64,
    is_final: bool,
    salt: [u8; CHUNK_SALT_SIZE],
    tree_seed: Zeroizing<[u8; WOTS_N]>,
    certs: Vec<[u8; SUBTREE_CERT_SIZE]>,
    sub3: Arc<Subtree>,
    data: ChunkBuf,
}

impl EncryptParams<'_> {
    fn encrypt_chunk_0(
        &self,
        is_final: bool,
        ht_root: [u8; WOTS_N],
        trailer_pk: [u8; WOTS_N],
        data: &mut [u8],
    ) -> Result<Box<[u8; MANIFEST_SIZE]>, Error> {
        self.dem.apply_chunk(0, data);
        let h_0 = first_chunk_hash(data);
        (self.seal_manifest)(Chunk0Summary {
            len: data.len() as u32,
            is_final,
            h_0,
            ht_root,
            trailer_pk,
        })
    }

    fn encrypt_subsequent(&self, mut chunk: SubseqChunk) -> Result<EncryptedChunk, Error> {
        let (hdr_key, body_key) = self.dem.chunk_keys(chunk.index);
        Dem::apply_chunk_with_key(&body_key, &mut chunk.data);
        let meta = ChunkMeta {
            len: chunk.data.len() as u32,
            is_final: chunk.is_final,
        }
        .encode();
        let d_i = chunk_digest(self.cm, chunk.index, &chunk.salt, &meta, &chunk.data);
        let addr = WotsAddr::chunk(chunk.index);
        let auth_path = chunk.sub3.auth_path(addr.leaf);
        let hdr = seal_chunk_header_with_key(
            &hdr_key,
            self.cm,
            chunk.index,
            &meta,
            &chunk.salt,
            |sig_slot| {
                wots_sign_into(&chunk.tree_seed, pub_seed_of(self.cm), addr, &d_i, sig_slot);
            },
            &auth_path,
        );
        Ok(EncryptedChunk {
            header: EncryptedHeader::Chunk {
                certs: chunk.certs,
                hdr,
            },
            data: chunk.data,
        })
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
                self.region.write_to(output)?;
            }
            EncryptedHeader::Chunk { certs, hdr } => {
                for cert in certs {
                    output.write_all(cert)?;
                }
                output.write_all(&**hdr)?;
            }
        }
        output.write_all(data)?;
        Ok(())
    }
}

fn drive_encrypt_multi<'a, 'scope, F>(
    params: &'scope EncryptParams<'_>,
    mut body: impl Read,
    mut carry: u8,
    mut chunk_0: ChunkBuf,
    pipe: &mut Pipeline<'a, 'scope, EncryptedChunk, F>,
) -> Result<(u64, Box<[u8; TRAILER_SIZE]>), Error>
where
    F: FnMut(EncryptedChunk) -> Result<ChunkBuf, Error>,
{
    let (mut ht, ht_root, trailer_pk) = HypertreeSigner::generate(params.cm)?;
    pipe.submit(0, move || {
        let manifest = params.encrypt_chunk_0(false, ht_root, trailer_pk, &mut chunk_0)?;
        Ok(EncryptedChunk {
            header: EncryptedHeader::Manifest(manifest),
            data: chunk_0,
        })
    })?;

    let mut payload_len = CHUNK_SIZE as u64;
    let mut index = 1u64;
    let (pad, trailer_task) = loop {
        let mut buf = pipe.acquire_buf()?;
        let lookahead = read_chunk_with_lookahead(&mut body, Some(carry), &mut buf)?;
        payload_len = payload_len
            .checked_add(buf.len() as u64)
            .filter(|&total| total <= MAX_PAYLOAD_LEN)
            .ok_or(Error::InvalidLength)?;
        if payload_len == MAX_PAYLOAD_LEN && lookahead.is_some() {
            return Err(Error::InvalidLength);
        }
        let mut salt_i = [0u8; CHUNK_SALT_SIZE];
        getrandom::fill(&mut salt_i).map_err(|_| Error::Randomness)?;

        let cur = index;
        index += 1;
        let (certs, sub3) = ht.prepare_chunk(cur - 1, params.dem, params.cm);
        let seed_copy = Zeroizing::new(*ht.tree_seed());

        let is_final = lookahead.is_none();
        pipe.submit(cur, move || {
            params.encrypt_subsequent(SubseqChunk {
                index: cur,
                is_final,
                salt: salt_i,
                tree_seed: seed_copy,
                certs,
                sub3,
                data: buf,
            })
        })?;

        if let Some(next) = lookahead {
            carry = next;
        } else {
            let unpadded = params.header_len + body_len(payload_len)? + TRAILER_SIZE as u64;
            let pad = padding_len(unpadded);
            let trailer = pipe.spawn_aux(move || {
                let d_end = trailer_digest(params.cm, payload_len);
                Ok(seal_trailer_with(
                    params.dem,
                    params.cm,
                    payload_len,
                    |sig_slot| ht.sign_trailer_into(&d_end, sig_slot),
                ))
            });
            break (pad, trailer);
        }
    };

    pipe.finish()?;
    Ok((pad, trailer_task.join()?))
}

/// Encrypt chunk 0 (and any subsequent chunks, subtree certs, padding, and trailer)
/// in a single pass (§6.1).
pub(crate) fn encrypt_body(
    params: &EncryptParams<'_>,
    mut body: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let mut chunk_0 = ChunkBuf::sensitive(Vec::new());
    let Some(carry) = read_chunk_with_lookahead(&mut body, None, &mut chunk_0)? else {
        let unpadded = params.header_len + chunk_0.len() as u64;
        let pad = padding_len(unpadded);
        let zero = [0u8; WOTS_N];
        let manifest = params.encrypt_chunk_0(true, zero, zero, &mut chunk_0)?;
        params.write_chunk(&mut output, &EncryptedHeader::Manifest(manifest), &chunk_0)?;
        chunk_0.clear();
        write_padding(&mut output, params.dem, pad)?;
        output.flush()?;
        return Ok(());
    };

    let workers = worker_budget();
    let mut on_ready = |chunk: EncryptedChunk| -> Result<ChunkBuf, Error> {
        params.write_chunk(&mut output, &chunk.header, &chunk.data)?;
        Ok(chunk.data)
    };
    let (pad, trailer) = if workers == 1 {
        let mut pipe = Pipeline::sync(true, 1, &mut on_ready);
        drive_encrypt_multi(params, body, carry, chunk_0, &mut pipe)?
    } else {
        rayon::in_place_scope(|scope| {
            let mut pipe = Pipeline::parallel(scope, workers, true, 1, &mut on_ready);
            drive_encrypt_multi(params, body, carry, chunk_0, &mut pipe)
        })?
    };

    write_padding(&mut output, params.dem, pad)?;
    output.write_all(&*trailer)?;
    output.flush()?;
    Ok(())
}

pub(super) enum VerifyKind {
    First([u8; 64]),
    Subsequent {
        hdr: ParsedChunkHeader,
        expected_root: [u8; WOTS_N],
    },
}

struct VerifiedChunk {
    data: ChunkBuf,
    valid: bool,
}

pub(super) fn verify_chunk(
    opened: &Opened,
    decrypt: bool,
    index: u64,
    kind: &VerifyKind,
    data: &mut [u8],
) -> bool {
    let ok = match kind {
        VerifyKind::First(h_0) => first_chunk_hash(data) == *h_0,
        VerifyKind::Subsequent { hdr, expected_root } => {
            let d_i = chunk_digest(&opened.cm, index, hdr.salt(), hdr.meta_bytes(), data);
            verify_subtree_proof(
                &opened.cm,
                WotsAddr::chunk(index),
                &d_i,
                hdr.wots_sig(),
                hdr.auth_path(),
                expected_root,
            )
        }
    };
    if ok && decrypt && !data.is_empty() {
        match kind {
            VerifyKind::First(_) => opened.dem.apply_chunk(0, data),
            VerifyKind::Subsequent { hdr, .. } => Dem::apply_chunk_with_key(hdr.body_key(), data),
        }
    }
    ok
}

pub(super) fn read_subsequent_chunk<R: Read>(
    opened: &Opened,
    stream: &mut FrameReader<R>,
    cur_roots: &mut [[u8; WOTS_N]; 4],
    i: u64,
    l_seen: u64,
    data: &mut ChunkBuf,
) -> Result<(u32, bool, VerifyKind), Error> {
    let j = i - 1;
    let mut cert_buf = boxed::zeroed::<SUBTREE_CERT_SIZE>();
    for (layer, stride) in LAYER_STRIDES {
        if j.is_multiple_of(stride) {
            let t_l = (j / stride) as u32;
            read_exact(stream, &mut *cert_buf)?;
            let root_l = open_and_verify_subtree_cert(
                &opened.dem,
                &opened.cm,
                layer,
                t_l,
                &cur_roots[usize::from(layer - 1)],
                &mut cert_buf,
            )?;
            cur_roots[usize::from(layer)] = root_l;
        }
    }

    let mut hdr_bytes = boxed::zeroed::<CHUNK_HEADER_SIZE>();
    read_exact(stream, &mut *hdr_bytes)?;
    let hdr = open_chunk_header(&opened.dem, &opened.cm, i, hdr_bytes)?;
    let ChunkMeta {
        len: len_i,
        is_final: is_final_i,
    } = hdr.meta();
    if !is_final_i {
        if len_i as usize != CHUNK_SIZE
            || l_seen
                .checked_add(u64::from(len_i))
                .is_none_or(|next| next >= MAX_PAYLOAD_LEN)
        {
            return Err(Error::InvalidMessage);
        }
    } else if len_i == 0
        || len_i as usize > CHUNK_SIZE
        || l_seen
            .checked_add(u64::from(len_i))
            .is_none_or(|next| next > MAX_PAYLOAD_LEN)
    {
        return Err(Error::InvalidMessage);
    }

    read_exact_growing(stream, len_i as usize, data)?;
    Ok((
        len_i,
        is_final_i,
        VerifyKind::Subsequent {
            hdr,
            expected_root: cur_roots[3],
        },
    ))
}

fn drive_verify_multi<'a, 'scope, R: Read, F>(
    opened: &'scope Opened,
    stream: &mut FrameReader<R>,
    decrypt: bool,
    pipe: &mut Pipeline<'a, 'scope, VerifiedChunk, F>,
) -> Result<u64, Error>
where
    F: FnMut(VerifiedChunk) -> Result<ChunkBuf, Error>,
{
    let mut buf = pipe.acquire_buf()?;
    read_exact_growing(stream, opened.len_0 as usize, &mut buf)?;
    let kind0 = VerifyKind::First(opened.h_0);
    pipe.submit(0, move || {
        let valid = verify_chunk(opened, decrypt, 0, &kind0, &mut buf);
        Ok(VerifiedChunk { data: buf, valid })
    })?;

    let mut cur_roots = [[0u8; WOTS_N]; 4];
    cur_roots[0] = opened.ht_root;

    let (mut l_seen, mut i) = (u64::from(opened.len_0), 1u64);
    let mut deferred_err = None;
    loop {
        let mut buf = pipe.acquire_buf()?;
        match read_subsequent_chunk(opened, stream, &mut cur_roots, i, l_seen, &mut buf) {
            Ok((len_i, is_final_i, kind)) => {
                let index = i;
                l_seen += u64::from(len_i);
                i += 1;
                pipe.submit(index, move || {
                    let valid = verify_chunk(opened, decrypt, index, &kind, &mut buf);
                    Ok(VerifiedChunk { data: buf, valid })
                })?;
                if is_final_i {
                    break;
                }
            }
            Err(err) if pipe.is_idle() => return Err(err),
            Err(err) => {
                deferred_err = Some(err);
                break;
            }
        }
    }

    pipe.finish()?;
    if let Some(err) = deferred_err {
        return Err(err);
    }
    Ok(l_seen)
}

/// Verify chunks, subtree certificates, padding, trailer (when multi-chunk), and exact frame EOF (§6.2).
/// When `output` is `Some`, decrypts and writes each verified chunk; when `None`,
/// skips AES-CTR payload decryption (§6.2.1).
pub(crate) fn verify_body<R: Read>(
    opened: &Opened,
    stream: &mut FrameReader<R>,
    mut output: Option<&mut dyn Write>,
) -> Result<u64, Error> {
    let decrypt = output.is_some();
    if opened.is_final_0 {
        let mut buf = ChunkBuf::new(Vec::new(), decrypt);
        read_exact_growing(stream, opened.len_0 as usize, &mut buf)?;
        if first_chunk_hash(&buf) != opened.h_0 {
            return Err(Error::InvalidMessage);
        }
        if let Some(out) = output.as_deref_mut()
            && !buf.is_empty()
        {
            opened.dem.apply_chunk(0, &mut buf);
            out.write_all(&buf)?;
        }
        let pad = padding_len(opened.header_len + u64::from(opened.len_0));
        verify_padding(stream, &opened.dem, pad)?;
        if stream.has_trailing_byte()? {
            return Err(Error::InvalidMessage);
        }
        return Ok(u64::from(opened.len_0));
    }

    let workers = worker_budget();
    let mut on_ready = |chunk: VerifiedChunk| -> Result<ChunkBuf, Error> {
        if !chunk.valid {
            return Err(Error::InvalidMessage);
        }
        if let Some(out) = output.as_deref_mut() {
            out.write_all(&chunk.data)?;
        }
        Ok(chunk.data)
    };
    let l_seen = if workers == 1 {
        let mut pipe = Pipeline::sync(decrypt, 0, &mut on_ready);
        drive_verify_multi(opened, stream, decrypt, &mut pipe)?
    } else {
        rayon::in_place_scope(|scope| {
            let mut pipe = Pipeline::parallel(scope, workers, decrypt, 0, &mut on_ready);
            drive_verify_multi(opened, stream, decrypt, &mut pipe)
        })?
    };

    let b = body_len(l_seen).map_err(|_| Error::InvalidMessage)?;
    let unpadded = opened.header_len + b + TRAILER_SIZE as u64;
    let pad = padding_len(unpadded);
    verify_padding(stream, &opened.dem, pad)?;

    let l_trailer = read_and_verify_trailer(&opened.dem, &opened.cm, &opened.trailer_pk, stream)?;
    if l_trailer != l_seen || stream.has_trailing_byte()? {
        return Err(Error::InvalidMessage);
    }
    Ok(l_seen)
}
