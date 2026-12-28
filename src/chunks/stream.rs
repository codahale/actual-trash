//! Streaming chunk encryption, inline postorder tree emission/verification,
//! and EOF signature authentication (§§5.3, 6.1–6.2).
use std::io::{Read, Write};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{
    ChunkBuf, ChunkMeta, MESSAGE_SIG_CTX, hash_padding, message_sign_message, open_chunk_header,
    pipeline::Pipeline, read_and_verify_trailer, read_chunk_with_lookahead, read_exact_growing,
    seal_chunk_header_with_key, seal_trailer, write_padding,
};
use crate::{
    CHUNK_SIZE, Error, Identity, MAX_PAYLOAD_LEN, SigningKey87,
    dem::{Dem, TreeCipher},
    digest::{Hash, Tree, TreeDomain},
    header::Opened,
    io_util::read_exact,
    keys::sign_bytes,
    layout::{CHUNK_HEADER_SIZE, TRAILER_SIZE, body_len, padding_len},
    signcryption::FrameReader,
};

struct EncryptedChunk {
    hdr: [u8; CHUNK_HEADER_SIZE],
    leaf: Option<Hash>,
    data: ChunkBuf,
}

fn encrypt_chunk(
    cm: &[u8; 64],
    dem: &Dem,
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
    let hdr = seal_chunk_header_with_key(&hdr_key, cm, index, &meta);
    let leaf = (!data.is_empty()).then(|| TreeDomain::BODY.leaf(cm, index, &data));
    Ok(EncryptedChunk { hdr, leaf, data })
}

fn drive_encrypt<'a, 'scope, F>(
    cm: &'scope [u8; 64],
    dem: &'scope Dem,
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
        pipe.submit(cur, move || encrypt_chunk(cm, dem, cur, is_final, buf))?;

        if let Some(next) = lookahead {
            carry = Some(next);
        } else {
            break;
        }
    }

    pipe.finish()?;
    Ok(payload_len)
}

/// Header metadata passed from [`crate::header::encrypt_stream`] to [`encrypt_body`].
pub(crate) struct BodyContext<'a> {
    pub(crate) cm: &'a [u8; 64],
    pub(crate) dem: &'a Dem,
    pub(crate) padded_recipient_count: u16,
    pub(crate) region_digest: &'a [u8; 64],
    pub(crate) header_len: u64,
}

/// Encrypt all chunks, inline postorder tree nodes, padding, and EOF-signed
/// trailer in a single pass with `O(log n)` tree memory (§6.1).
pub(crate) fn encrypt_body(
    sender: &SigningKey87,
    ctx: &BodyContext<'_>,
    body: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let mut tree = Tree::new(TreeDomain::BODY, ctx.cm);
    let mut tree_cipher = TreeCipher::default();
    let mut node_idx = 0u64;

    let mut emit_node = |out: &mut dyn Write, children: &[Hash; 2]| -> Result<(), Error> {
        let mut encrypted = *children;
        tree_cipher.apply_node(ctx.dem, node_idx, &mut encrypted);
        node_idx += 1;
        out.write_all(encrypted.as_flattened())?;
        Ok(())
    };

    let payload_len = {
        let on_ready = |chunk: EncryptedChunk| -> Result<ChunkBuf, Error> {
            output.write_all(&chunk.hdr)?;
            if !chunk.data.is_empty() {
                output.write_all(&chunk.data)?;
            }
            if let Some(leaf) = chunk.leaf {
                tree.push(leaf, |children| emit_node(&mut output, children))?;
            }
            Ok(chunk.data)
        };
        Pipeline::run(true, on_ready, |pipe| {
            drive_encrypt(ctx.cm, ctx.dem, body, pipe)
        })?
    };

    let body_root = tree.root(|children| emit_node(&mut output, children))?;

    let unpadded = ctx.header_len + body_len(payload_len)? + TRAILER_SIZE as u64;
    let pad = padding_len(unpadded);
    let h_pad = write_padding(&mut output, ctx.cm, pad)?;

    let sender_id = Identity::from_verifying_key(sender.verifying_key());
    let msg = message_sign_message(
        ctx.cm,
        sender_id.as_bytes(),
        ctx.padded_recipient_count,
        ctx.region_digest,
        payload_len,
        &body_root,
        &h_pad,
    );
    let sig_end = sign_bytes(sender, &msg, MESSAGE_SIG_CTX)?;
    let trailer = seal_trailer(ctx.dem, ctx.cm, payload_len, &body_root, &h_pad, &sig_end);
    output.write_all(&*trailer)?;
    output.flush()?;
    Ok(())
}

struct VerifiedChunk {
    data: ChunkBuf,
    leaf: Option<Hash>,
    inline_nodes: Vec<[Hash; 2]>,
}

pub(super) fn read_chunk(
    opened: &Opened,
    stream: &mut impl Read,
    i: u64,
    l_seen: u64,
    data: &mut ChunkBuf,
) -> Result<(u32, bool, Zeroizing<[u8; 32]>), Error> {
    let mut hdr_bytes = [0u8; CHUNK_HEADER_SIZE];
    read_exact(stream, &mut hdr_bytes)?;
    let (
        ChunkMeta {
            len: len_i,
            is_final: is_final_i,
        },
        body_key,
    ) = open_chunk_header(&opened.dem, &opened.cm, i, hdr_bytes)?;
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
    Ok((len_i, is_final_i, body_key))
}

fn read_encrypted_node(stream: &mut impl Read) -> Result<[Hash; 2], Error> {
    let mut pair = [[0u8; 64]; 2];
    read_exact(stream, pair.as_flattened_mut())?;
    Ok(pair)
}

fn read_inline_nodes(stream: &mut impl Read, count: usize) -> Result<Vec<[Hash; 2]>, Error> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let mut nodes = vec![[[0u8; 64]; 2]; count];
    read_exact(stream, nodes.as_flattened_mut().as_flattened_mut())?;
    Ok(nodes)
}

fn verify_inline_node(
    dem: &Dem,
    tree_cipher: &mut TreeCipher,
    node_idx: &mut u64,
    mut pair: [Hash; 2],
    expected: &[Hash; 2],
) -> Result<(), Error> {
    tree_cipher.apply_node(dem, *node_idx, &mut pair);
    *node_idx += 1;
    if !bool::from(pair.as_flattened().ct_eq(expected.as_flattened())) {
        return Err(Error::InvalidMessage);
    }
    Ok(())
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
        let step = read_chunk(opened, stream, i, l_seen, &mut buf).and_then(
            |(len_i, is_final_i, body_key)| {
                let merges = if len_i > 0 {
                    (i + 1).trailing_zeros() as usize
                } else {
                    0
                };
                let inline_nodes = read_inline_nodes(stream, merges)?;
                Ok((len_i, is_final_i, body_key, inline_nodes))
            },
        );
        match step {
            Ok((len_i, is_final_i, body_key, inline_nodes)) => {
                let index = i;
                l_seen += u64::from(len_i);
                i += 1;
                pipe.submit(index, move || {
                    let leaf = (len_i > 0).then(|| TreeDomain::BODY.leaf(&opened.cm, index, &buf));
                    if decrypt && len_i > 0 {
                        Dem::apply_chunk_with_key(&body_key, &mut buf);
                    }
                    Ok(VerifiedChunk {
                        data: buf,
                        leaf,
                        inline_nodes,
                    })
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

/// Verify chunks, inline postorder tree nodes, padding, EOF `σ_end`, and exact
/// frame EOF (§6.2). When `staging` is `Some`, decrypts and writes plaintext
/// chunks to private staging; when `None`, skips AES-CTR payload decryption (§6.2.1).
pub(crate) fn verify_body<R: Read>(
    opened: &Opened,
    stream: &mut FrameReader<R>,
    mut staging: Option<&mut dyn Write>,
) -> Result<u64, Error> {
    let decrypt = staging.is_some();
    let mut tree = Tree::new(TreeDomain::BODY, &opened.cm);
    let mut tree_cipher = TreeCipher::default();
    let mut node_idx = 0u64;

    let l_seen = {
        let on_ready = |chunk: VerifiedChunk| -> Result<ChunkBuf, Error> {
            if let Some(leaf) = chunk.leaf {
                let mut nodes = chunk.inline_nodes.into_iter();
                tree.push(leaf, |expected| {
                    let pair = nodes.next().ok_or(Error::InvalidMessage)?;
                    verify_inline_node(&opened.dem, &mut tree_cipher, &mut node_idx, pair, expected)
                })?;
                debug_assert!(nodes.next().is_none());
            }
            if let Some(out) = staging.as_deref_mut()
                && !chunk.data.is_empty()
            {
                out.write_all(&chunk.data)?;
            }
            Ok(chunk.data)
        };
        Pipeline::run(decrypt, on_ready, |pipe| {
            drive_verify(opened, stream, decrypt, pipe)
        })?
    };

    let body_root_computed = tree.root(|expected| {
        let pair = read_encrypted_node(stream)?;
        verify_inline_node(&opened.dem, &mut tree_cipher, &mut node_idx, pair, expected)
    })?;

    let b = body_len(l_seen).map_err(|_| Error::InvalidMessage)?;
    let unpadded = opened.header_len + b + TRAILER_SIZE as u64;
    let pad = padding_len(unpadded);
    let h_pad_computed = hash_padding(stream, &opened.cm, pad)?;

    let (l_trailer, body_root_trailer, h_pad_trailer) = read_and_verify_trailer(opened, stream)?;
    if l_trailer != l_seen
        || !bool::from(body_root_computed.ct_eq(&body_root_trailer))
        || !bool::from(h_pad_computed.ct_eq(&h_pad_trailer))
        || stream.has_trailing_byte()?
    {
        return Err(Error::InvalidMessage);
    }
    Ok(l_seen)
}
