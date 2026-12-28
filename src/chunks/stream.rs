//! Streaming chunk encryption, authentication, and decryption (§§6.1–6.2).
use std::io::{Read, Write};

use subtle::ConstantTimeEq;
use verified_garbage::mldsa87::PreparedSigningKey87;

use super::{
    CHUNK_SIG_CTX, ChunkBuf, ChunkMeta, ParsedChunkHeader, TRAILER_SIG_CTX, chunk_digest,
    chunk_sign_message, hash_padding, open_chunk_header, pipeline::Pipeline,
    read_and_verify_trailer, read_chunk_with_lookahead, read_exact_growing,
    seal_chunk_header_with_key, seal_trailer, trailer_sign_message, write_padding,
};
use crate::{
    CHUNK_SIZE, Error, MAX_PAYLOAD_LEN, boxed,
    dem::Dem,
    header::Opened,
    io_util::read_exact,
    keys::sign_prepared,
    layout::{CHUNK_HEADER_SIZE, TRAILER_SIZE, body_len, padding_len},
    signcryption::FrameReader,
};

struct EncryptedChunk {
    hdr: Box<[u8; CHUNK_HEADER_SIZE]>,
    data: ChunkBuf,
}

fn encrypt_chunk(
    cm: &[u8; 64],
    dem: &Dem,
    ephem: &PreparedSigningKey87,
    index: u64,
    is_final: bool,
    mut data: ChunkBuf,
) -> Result<EncryptedChunk, Error> {
    let (hdr_key, body_key) = dem.chunk_keys(index);
    Dem::apply_chunk_with_key(&body_key, &mut data);
    let meta = ChunkMeta {
        len: data.len() as u32,
        is_final,
    }
    .encode();
    let d_i = chunk_digest(cm, index, &meta, &data);
    let msg = chunk_sign_message(cm, index, &meta, &d_i);
    let sig = sign_prepared(ephem, &msg, CHUNK_SIG_CTX)?;
    let hdr = seal_chunk_header_with_key(&hdr_key, cm, index, &meta, &sig);
    Ok(EncryptedChunk { hdr, data })
}

fn write_chunk(output: &mut impl Write, chunk: &EncryptedChunk) -> Result<(), Error> {
    output.write_all(&*chunk.hdr)?;
    if !chunk.data.is_empty() {
        output.write_all(&chunk.data)?;
    }
    Ok(())
}

fn drive_encrypt<'a, 'scope, F>(
    cm: &'scope [u8; 64],
    dem: &'scope Dem,
    ephem: &'scope PreparedSigningKey87,
    mut body: impl Read,
    pipe: &mut Pipeline<'a, 'scope, EncryptedChunk, F>,
) -> Result<u64, Error>
where
    F: FnMut(EncryptedChunk) -> Result<ChunkBuf, Error>,
{
    let mut carry = None;
    let mut payload_len = 0u64;
    let mut index = 0u64;
    loop {
        let mut buf = pipe.acquire_buf()?;
        let lookahead = read_chunk_with_lookahead(&mut body, carry, &mut buf)?;
        payload_len = payload_len
            .checked_add(buf.len() as u64)
            .filter(|&total| total <= MAX_PAYLOAD_LEN)
            .ok_or(Error::InvalidLength)?;
        if payload_len == MAX_PAYLOAD_LEN && lookahead.is_some() {
            return Err(Error::InvalidLength);
        }

        let cur = index;
        index += 1;
        let is_final = lookahead.is_none();
        pipe.submit(cur, move || {
            encrypt_chunk(cm, dem, ephem, cur, is_final, buf)
        })?;

        if let Some(next) = lookahead {
            carry = Some(next);
        } else {
            break;
        }
    }

    pipe.finish()?;
    Ok(payload_len)
}

/// Encrypt all chunks, padding, and trailer in a single pass (§6.1).
pub(crate) fn encrypt_body(
    cm: &[u8; 64],
    dem: &Dem,
    header_len: u64,
    ephem: &PreparedSigningKey87,
    body: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let on_ready = |chunk: EncryptedChunk| -> Result<ChunkBuf, Error> {
        write_chunk(&mut output, &chunk)?;
        Ok(chunk.data)
    };
    let payload_len = Pipeline::run(true, on_ready, |pipe| {
        drive_encrypt(cm, dem, ephem, body, pipe)
    })?;

    let unpadded = header_len + body_len(payload_len)? + TRAILER_SIZE as u64;
    let pad = padding_len(unpadded);
    let h_pad = write_padding(&mut output, cm, pad)?;
    let trailer_msg = trailer_sign_message(cm, payload_len, &h_pad);
    let sig_end = sign_prepared(ephem, &trailer_msg, TRAILER_SIG_CTX)?;
    let trailer = seal_trailer(dem, cm, payload_len, &h_pad, &sig_end);
    output.write_all(&*trailer)?;
    output.flush()?;
    Ok(())
}

struct VerifiedChunk {
    data: ChunkBuf,
    valid: bool,
}

pub(super) fn read_chunk(
    opened: &Opened,
    stream: &mut impl Read,
    i: u64,
    l_seen: u64,
    data: &mut ChunkBuf,
) -> Result<(u32, bool, ParsedChunkHeader), Error> {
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
    Ok((len_i, is_final_i, hdr))
}

fn drive_verify<'a, 'scope, F>(
    opened: &'scope Opened,
    stream: &mut impl Read,
    decrypt: bool,
    pipe: &mut Pipeline<'a, 'scope, VerifiedChunk, F>,
) -> Result<u64, Error>
where
    F: FnMut(VerifiedChunk) -> Result<ChunkBuf, Error>,
{
    let (mut l_seen, mut i) = (0u64, 0u64);
    let mut deferred_err = None;
    loop {
        let mut buf = pipe.acquire_buf()?;
        match read_chunk(opened, stream, i, l_seen, &mut buf) {
            Ok((len_i, is_final_i, hdr)) => {
                let index = i;
                l_seen += u64::from(len_i);
                i += 1;
                pipe.submit(index, move || {
                    let valid = hdr.verify_and_decrypt(
                        &opened.cm,
                        index,
                        &opened.ephem_vk,
                        decrypt,
                        &mut buf,
                    );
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

/// Verify chunks, padding, trailer, and exact frame EOF (§6.2).
/// When `output` is `Some`, decrypts and writes each verified chunk; when `None`,
/// skips AES-CTR payload decryption (§6.2.1).
pub(crate) fn verify_body<R: Read>(
    opened: &Opened,
    stream: &mut FrameReader<R>,
    mut output: Option<&mut dyn Write>,
) -> Result<u64, Error> {
    let decrypt = output.is_some();
    let on_ready = |chunk: VerifiedChunk| -> Result<ChunkBuf, Error> {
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
    let l_seen = Pipeline::run(decrypt, on_ready, |pipe| {
        drive_verify(opened, stream, decrypt, pipe)
    })?;

    let b = body_len(l_seen).map_err(|_| Error::InvalidMessage)?;
    let unpadded = opened.header_len + b + TRAILER_SIZE as u64;
    let pad = padding_len(unpadded);
    let h_pad_computed = hash_padding(stream, &opened.cm, pad)?;

    let (l_trailer, h_pad_trailer) =
        read_and_verify_trailer(&opened.dem, &opened.cm, &opened.ephem_vk, stream)?;
    if l_trailer != l_seen
        || !bool::from(h_pad_computed.ct_eq(&h_pad_trailer))
        || stream.has_trailing_byte()?
    {
        return Err(Error::InvalidMessage);
    }
    Ok(l_seen)
}
