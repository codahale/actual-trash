//! Streaming chunk encryption, inline postorder tree emission/verification,
//! and EOF signature authentication (§§5.3, 6.1–6.2).
use std::io::{Read, Write};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{
    ChunkBuf, ChunkMeta, MESSAGE_SIG_CTX, hash_padding, message_sign_message,
    pipeline::{Operation, Pipeline},
    read_and_verify_trailer, read_chunk_header, read_chunk_with_lookahead, read_exact_growing,
    seal_chunk_header_with_key, seal_trailer, write_padding,
};
use crate::{
    Error, Identity, PinnedSigner, Signer,
    dem::{Dem, TreeCipher},
    digest::{Hash, Tree, TreeDomain},
    header::Opened,
    io_util::read_exact,
    keys::sign_bytes,
    layout::{CHUNK_HEADER_SIZE, padding_len, unpadded_message_len},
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
    meta: ChunkMeta,
    mut data: ChunkBuf,
) -> Result<EncryptedChunk, Error> {
    let (hdr_key, body_key) = dem.chunk_keys(index);
    Dem::apply_chunk_with_key(&body_key, &mut data);
    let hdr = seal_chunk_header_with_key(&hdr_key, cm, index, &meta.encode());
    let leaf = (!data.is_empty()).then(|| TreeDomain::BODY.leaf(cm, index, &data));
    Ok(EncryptedChunk { hdr, leaf, data })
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
    sender: &PinnedSigner<'_>,
    ctx: &BodyContext<'_>,
    mut body: impl Read,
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

    let mut payload_len = 0u64;
    {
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
        let mut carry = None;
        Pipeline::run(
            Operation::Encrypt,
            |index, mut buf| {
                carry = read_chunk_with_lookahead(&mut body, carry, &mut buf)?;
                let meta = ChunkMeta {
                    len: buf.len() as u32,
                    is_final: carry.is_none(),
                };
                payload_len = meta.end_offset(payload_len).ok_or(Error::InvalidLength)?;
                Ok((meta.is_final, move || {
                    encrypt_chunk(ctx.cm, ctx.dem, index, meta, buf)
                }))
            },
            on_ready,
        )?;
    }

    let body_root = tree.root(|children| emit_node(&mut output, children))?;

    let unpadded = unpadded_message_len(ctx.header_len, payload_len)?;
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

pub(crate) fn read_chunk(
    opened: &Opened,
    stream: &mut impl Read,
    i: u64,
    l_seen: &mut u64,
    data: &mut ChunkBuf,
) -> Result<(bool, Zeroizing<[u8; 32]>), Error> {
    let (meta, body_key) = read_chunk_header(stream, &opened.dem, &opened.cm, i)?;
    let end = meta.end_offset(*l_seen).ok_or(Error::InvalidMessage)?;
    read_exact_growing(stream, meta.len as usize, data)?;
    *l_seen = end;
    Ok((meta.is_final, body_key))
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

/// Verify chunks, inline postorder tree nodes, padding, and the signed trailer
/// (§6.2). The caller checks for trailing bytes. Decrypt into private staging
/// when supplied, otherwise skip payload decryption (§6.2.1).
pub(crate) fn verify_body(
    opened: &Opened,
    stream: &mut impl Read,
    mut staging: Option<&mut dyn Write>,
) -> Result<u64, Error> {
    let decrypt = staging.is_some();
    let mut tree = Tree::new(TreeDomain::BODY, &opened.cm);
    let mut tree_cipher = TreeCipher::default();
    let mut node_idx = 0u64;

    let mut l_seen = 0u64;
    {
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
        let operation = if decrypt {
            Operation::Decrypt
        } else {
            Operation::Hash
        };
        Pipeline::run(
            operation,
            |index, mut buf| {
                let (is_final, body_key) =
                    read_chunk(opened, stream, index, &mut l_seen, &mut buf)?;
                let merges = (index + 1).trailing_zeros() as usize;
                let inline_nodes = read_inline_nodes(stream, merges)?;
                Ok((is_final, move || {
                    let leaf =
                        (!buf.is_empty()).then(|| TreeDomain::BODY.leaf(&opened.cm, index, &buf));
                    if decrypt && !buf.is_empty() {
                        Dem::apply_chunk_with_key(&body_key, &mut buf);
                    }
                    Ok(VerifiedChunk {
                        data: buf,
                        leaf,
                        inline_nodes,
                    })
                }))
            },
            on_ready,
        )?;
    }

    let body_root_computed = tree.root(|expected| {
        let pair = read_encrypted_node(stream)?;
        verify_inline_node(&opened.dem, &mut tree_cipher, &mut node_idx, pair, expected)
    })?;

    let unpadded =
        unpadded_message_len(opened.header_len, l_seen).map_err(|_| Error::InvalidMessage)?;
    let pad = padding_len(unpadded);
    let h_pad_computed = hash_padding(stream, &opened.cm, pad)?;

    let (l_trailer, body_root_trailer, h_pad_trailer) = read_and_verify_trailer(opened, stream)?;
    if l_trailer != l_seen
        || !bool::from(body_root_computed.ct_eq(&body_root_trailer))
        || !bool::from(h_pad_computed.ct_eq(&h_pad_trailer))
    {
        return Err(Error::InvalidMessage);
    }
    Ok(l_seen)
}
