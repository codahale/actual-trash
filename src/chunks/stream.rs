//! Streaming chunk encryption, authentication, and decryption (§§6.1–6.2).
use std::{
    io::{Read, Write},
    sync::Arc,
};

use zeroize::Zeroizing;

use super::{
    CHUNK_SALT_SIZE, ChunkBuf, ChunkMeta, ParsedChunkHeader, chunk_digest, open_chunk_header,
    pipeline::{Pipeline, worker_budget},
    read_and_verify_trailer, read_chunk_with_lookahead, read_exact_growing,
    seal_chunk_header_with_key, seal_trailer_with, trailer_digest, verify_padding, write_padding,
};
use crate::{
    CHUNK_SIZE, Error, MAX_PAYLOAD_LEN, boxed,
    dem::Dem,
    header::Opened,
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

struct EncryptedChunk {
    certs: Vec<[u8; SUBTREE_CERT_SIZE]>,
    hdr: Box<[u8; CHUNK_HEADER_SIZE]>,
    data: ChunkBuf,
}

struct ChunkTask {
    index: u64,
    is_final: bool,
    salt: [u8; CHUNK_SALT_SIZE],
    tree_seed: Zeroizing<[u8; WOTS_N]>,
    certs: Vec<[u8; SUBTREE_CERT_SIZE]>,
    sub3: Arc<Subtree>,
    data: ChunkBuf,
}

fn encrypt_chunk(cm: &[u8; 64], dem: &Dem, mut chunk: ChunkTask) -> EncryptedChunk {
    let (hdr_key, body_key) = dem.chunk_keys(chunk.index);
    Dem::apply_chunk_with_key(&body_key, &mut chunk.data);
    let meta = ChunkMeta {
        len: chunk.data.len() as u32,
        is_final: chunk.is_final,
    }
    .encode();
    let d_i = chunk_digest(cm, chunk.index, &chunk.salt, &meta, &chunk.data);
    let addr = WotsAddr::chunk(chunk.index);
    let auth_path = chunk.sub3.auth_path(addr.leaf);
    let hdr = seal_chunk_header_with_key(
        &hdr_key,
        cm,
        chunk.index,
        &meta,
        &chunk.salt,
        |sig_slot| {
            wots_sign_into(&chunk.tree_seed, pub_seed_of(cm), addr, &d_i, sig_slot);
        },
        &auth_path,
    );
    EncryptedChunk {
        certs: chunk.certs,
        hdr,
        data: chunk.data,
    }
}

fn write_chunk(output: &mut impl Write, chunk: &EncryptedChunk) -> Result<(), Error> {
    for cert in &chunk.certs {
        output.write_all(cert)?;
    }
    output.write_all(&*chunk.hdr)?;
    if !chunk.data.is_empty() {
        output.write_all(&chunk.data)?;
    }
    Ok(())
}

fn drive_encrypt<'a, 'scope, F>(
    cm: &'scope [u8; 64],
    dem: &'scope Dem,
    header_len: u64,
    mut ht: HypertreeSigner,
    mut body: impl Read,
    pipe: &mut Pipeline<'a, 'scope, EncryptedChunk, F>,
) -> Result<(u64, Box<[u8; TRAILER_SIZE]>), Error>
where
    F: FnMut(EncryptedChunk) -> Result<ChunkBuf, Error>,
{
    let mut carry = None;
    let mut payload_len = 0u64;
    let mut index = 0u64;
    let (pad, trailer_task) = loop {
        let mut buf = pipe.acquire_buf()?;
        let lookahead = read_chunk_with_lookahead(&mut body, carry, &mut buf)?;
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
        let (certs, sub3) = ht.prepare_chunk(cur, dem, cm);
        let seed_copy = Zeroizing::new(*ht.tree_seed());

        let is_final = lookahead.is_none();
        pipe.submit(cur, move || {
            Ok(encrypt_chunk(
                cm,
                dem,
                ChunkTask {
                    index: cur,
                    is_final,
                    salt: salt_i,
                    tree_seed: seed_copy,
                    certs,
                    sub3,
                    data: buf,
                },
            ))
        })?;

        if let Some(next) = lookahead {
            carry = Some(next);
        } else {
            let unpadded = header_len + body_len(payload_len)? + TRAILER_SIZE as u64;
            let pad = padding_len(unpadded);
            let trailer = pipe.spawn_aux(move || {
                let d_end = trailer_digest(cm, payload_len);
                Ok(seal_trailer_with(dem, cm, payload_len, |sig_slot| {
                    ht.sign_trailer_into(&d_end, sig_slot);
                }))
            });
            break (pad, trailer);
        }
    };

    pipe.finish()?;
    Ok((pad, trailer_task.join()?))
}

/// Encrypt all chunks, subtree certificates, padding, and trailer in a single pass (§6.1).
pub(crate) fn encrypt_body(
    cm: &[u8; 64],
    dem: &Dem,
    header_len: u64,
    ht: HypertreeSigner,
    body: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let workers = worker_budget();
    let mut on_ready = |chunk: EncryptedChunk| -> Result<ChunkBuf, Error> {
        write_chunk(&mut output, &chunk)?;
        Ok(chunk.data)
    };
    let (pad, trailer) = if workers == 1 {
        let mut pipe = Pipeline::sync(true, &mut on_ready);
        drive_encrypt(cm, dem, header_len, ht, body, &mut pipe)?
    } else {
        rayon::in_place_scope(|scope| {
            let mut pipe = Pipeline::parallel(scope, workers, true, &mut on_ready);
            drive_encrypt(cm, dem, header_len, ht, body, &mut pipe)
        })?
    };

    write_padding(&mut output, dem, pad)?;
    output.write_all(&*trailer)?;
    output.flush()?;
    Ok(())
}

pub(super) struct ChunkProof {
    hdr: ParsedChunkHeader,
    expected_root: [u8; WOTS_N],
}

struct VerifiedChunk {
    data: ChunkBuf,
    valid: bool,
}

pub(super) fn verify_chunk(
    opened: &Opened,
    decrypt: bool,
    index: u64,
    proof: &ChunkProof,
    data: &mut [u8],
) -> bool {
    let d_i = chunk_digest(
        &opened.cm,
        index,
        proof.hdr.salt(),
        proof.hdr.meta_bytes(),
        data,
    );
    let ok = verify_subtree_proof(
        &opened.cm,
        WotsAddr::chunk(index),
        &d_i,
        proof.hdr.wots_sig(),
        proof.hdr.auth_path(),
        &proof.expected_root,
    );
    if ok && decrypt {
        Dem::apply_chunk_with_key(proof.hdr.body_key(), data);
    }
    ok
}

pub(super) fn read_chunk<R: Read>(
    opened: &Opened,
    stream: &mut FrameReader<R>,
    cur_roots: &mut [[u8; WOTS_N]; 4],
    i: u64,
    l_seen: u64,
    data: &mut ChunkBuf,
) -> Result<(u32, bool, ChunkProof), Error> {
    let mut cert_buf = boxed::zeroed::<SUBTREE_CERT_SIZE>();
    for (layer, stride) in LAYER_STRIDES {
        if i.is_multiple_of(stride) {
            let t_l = (i / stride) as u32;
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
    } else if (i > 0 && len_i == 0)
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
        ChunkProof {
            hdr,
            expected_root: cur_roots[3],
        },
    ))
}

fn drive_verify<'a, 'scope, R: Read, F>(
    opened: &'scope Opened,
    stream: &mut FrameReader<R>,
    decrypt: bool,
    pipe: &mut Pipeline<'a, 'scope, VerifiedChunk, F>,
) -> Result<u64, Error>
where
    F: FnMut(VerifiedChunk) -> Result<ChunkBuf, Error>,
{
    let mut cur_roots = [[0u8; WOTS_N]; 4];
    cur_roots[0] = opened.ht_root;

    let (mut l_seen, mut i) = (0u64, 0u64);
    let mut deferred_err = None;
    loop {
        let mut buf = pipe.acquire_buf()?;
        match read_chunk(opened, stream, &mut cur_roots, i, l_seen, &mut buf) {
            Ok((len_i, is_final_i, proof)) => {
                let index = i;
                l_seen += u64::from(len_i);
                i += 1;
                pipe.submit(index, move || {
                    let valid = verify_chunk(opened, decrypt, index, &proof, &mut buf);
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

/// Verify chunks, subtree certificates, padding, trailer, and exact frame EOF (§6.2).
/// When `output` is `Some`, decrypts and writes each verified chunk; when `None`,
/// skips AES-CTR payload decryption (§6.2.1).
pub(crate) fn verify_body<R: Read>(
    opened: &Opened,
    stream: &mut FrameReader<R>,
    mut output: Option<&mut dyn Write>,
) -> Result<u64, Error> {
    let decrypt = output.is_some();
    let workers = worker_budget();
    let mut on_ready = |chunk: VerifiedChunk| -> Result<ChunkBuf, Error> {
        if !chunk.valid {
            return Err(Error::InvalidMessage);
        }
        if let Some(out) = output.as_deref_mut()
            && !chunk.data.is_empty()
        {
            out.write_all(&chunk.data)?;
        }
        Ok(chunk.data)
    };
    let l_seen = if workers == 1 {
        let mut pipe = Pipeline::sync(decrypt, &mut on_ready);
        drive_verify(opened, stream, decrypt, &mut pipe)?
    } else {
        rayon::in_place_scope(|scope| {
            let mut pipe = Pipeline::parallel(scope, workers, decrypt, &mut on_ready);
            drive_verify(opened, stream, decrypt, &mut pipe)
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
