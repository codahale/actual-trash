//! Streaming single-chunk and multi-chunk encryption, authentication, and decryption (§§6.1–6.2).
use std::{
    io::{Read, Write},
    sync::Arc,
};

use zeroize::Zeroizing;

use super::{
    CHUNK_META_SIZE, CHUNK_SALT_SIZE, ChunkBuf, OpenedChunkHeader, chunk_digest, chunk_meta,
    first_chunk_hash, open_chunk_header, parse_chunk_meta,
    pipeline::{Pipeline, worker_budget},
    read_and_verify_trailer, read_chunk_with_lookahead, read_exact_growing,
    seal_chunk_header_with_key, seal_trailer, trailer_digest, verify_padding, write_padding,
};
use crate::{
    CHUNK_SIZE, Error, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, PaddingPolicy,
    dem::Dem,
    header::{MANIFEST_SIZE, Opened, Region},
    hypertree::{
        HT_AUTH_SIZE, HypertreeSigner, Subtree, WOTS_N, WOTS_SIG_SIZE,
        open_and_verify_subtree_cert, pub_seed_of, verify_subtree_proof, wots_sign,
    },
    io_util::read_exact,
    layout::{
        CHUNK_HEADER_SIZE, SUBTREE_CERT_SIZE, TRAILER_SIZE, body_len, checked_padding_len,
        total_certs,
    },
    signcryption::FrameReader,
};

type ManifestSealer<'a> = &'a (
        dyn Fn(
    u32,
    bool,
    u64,
    &[u8; 64],
    &[u8; WOTS_N],
    &[u8; WOTS_N],
) -> Result<Box<[u8; MANIFEST_SIZE]>, Error>
            + Sync
    );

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

impl EncryptParams<'_> {
    fn encrypt_chunk_0(
        &self,
        is_final: bool,
        pad: u64,
        ht_root: &[u8; WOTS_N],
        trailer_pk: &[u8; WOTS_N],
        data: &mut [u8],
    ) -> Result<Box<[u8; MANIFEST_SIZE]>, Error> {
        self.dem.apply_chunk(0, data);
        let h_0 = first_chunk_hash(data);
        (self.seal_manifest)(data.len() as u32, is_final, pad, &h_0, ht_root, trailer_pk)
    }

    #[allow(clippy::too_many_arguments)]
    fn encrypt_subsequent(
        &self,
        index: u64,
        is_final: bool,
        pad: u64,
        salt_i: [u8; CHUNK_SALT_SIZE],
        tree_seed: Zeroizing<[u8; WOTS_N]>,
        certs: Vec<[u8; SUBTREE_CERT_SIZE]>,
        sub3: Arc<Subtree>,
        mut data: ChunkBuf,
    ) -> Result<EncryptedChunk, Error> {
        let (hdr_key, body_key) = self.dem.chunk_keys(index);
        Dem::apply_chunk_with_key(&body_key, &mut data);
        let meta = chunk_meta(data.len() as u32, is_final, pad);
        let d_i = chunk_digest(self.cm, index, &salt_i, &meta, &data);
        let j = index - 1;
        let t_3 = (j / 64) as u32;
        let leaf = (j % 64) as u8;
        let wots_sig = wots_sign(&tree_seed, pub_seed_of(self.cm), 3, t_3, leaf, &d_i);
        let auth_path = sub3.auth_path(leaf);
        let hdr = Box::new(seal_chunk_header_with_key(
            &hdr_key, self.cm, index, &meta, &salt_i, &wots_sig, &auth_path,
        ));
        Ok(EncryptedChunk {
            header: EncryptedHeader::Chunk { certs, hdr },
            data,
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
    message_padding: &PaddingPolicy,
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
        let manifest = params.encrypt_chunk_0(false, 0, &ht_root, &trailer_pk, &mut chunk_0)?;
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

        if let Some(next) = lookahead {
            carry = next;
            pipe.submit(cur, move || {
                params.encrypt_subsequent(cur, false, 0, salt_i, seed_copy, certs, sub3, buf)
            })?;
        } else {
            let minimum = params.header_len + body_len(payload_len)? + TRAILER_SIZE as u64;
            let (pad, total) = checked_padding_len(minimum, message_padding)?;
            pipe.submit(cur, move || {
                params.encrypt_subsequent(cur, true, pad, salt_i, seed_copy, certs, sub3, buf)
            })?;
            let trailer = pipe.spawn_aux(move || {
                let d_end = trailer_digest(params.cm, total, payload_len);
                let sig_end = ht.sign_trailer(&d_end);
                Ok(Box::new(seal_trailer(
                    params.dem,
                    params.cm,
                    total,
                    payload_len,
                    &sig_end,
                )))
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
    message_padding: &PaddingPolicy,
    mut body: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let mut chunk_0 = ChunkBuf::sensitive(Vec::new());
    let Some(carry) = read_chunk_with_lookahead(&mut body, None, &mut chunk_0)? else {
        let minimum = params.header_len + chunk_0.len() as u64;
        let (pad, _) = checked_padding_len(minimum, message_padding)?;
        let zero = [0u8; WOTS_N];
        let manifest = params.encrypt_chunk_0(true, pad, &zero, &zero, &mut chunk_0)?;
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
        drive_encrypt_multi(params, message_padding, body, carry, chunk_0, &mut pipe)?
    } else {
        rayon::in_place_scope(|scope| {
            let mut pipe = Pipeline::parallel(scope, workers, true, 1, &mut on_ready);
            drive_encrypt_multi(params, message_padding, body, carry, chunk_0, &mut pipe)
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
        meta: [u8; CHUNK_META_SIZE],
        hdr: Box<Zeroizing<[u8; CHUNK_HEADER_SIZE]>>,
        body_key: Zeroizing<[u8; 32]>,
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
        VerifyKind::Subsequent {
            meta,
            hdr,
            expected_root,
            ..
        } => {
            let salt: &[u8; CHUNK_SALT_SIZE] = hdr
                [CHUNK_META_SIZE..CHUNK_META_SIZE + CHUNK_SALT_SIZE]
                .try_into()
                .unwrap();
            let sig_start = CHUNK_META_SIZE + CHUNK_SALT_SIZE;
            let wots_sig: &[u8; WOTS_SIG_SIZE] = hdr[sig_start..sig_start + WOTS_SIG_SIZE]
                .try_into()
                .unwrap();
            let path_start = sig_start + WOTS_SIG_SIZE;
            let auth_path: &[u8; HT_AUTH_SIZE] = hdr[path_start..path_start + HT_AUTH_SIZE]
                .try_into()
                .unwrap();
            let d_i = chunk_digest(&opened.cm, index, salt, meta, data);
            let j = index - 1;
            let t_3 = (j / 64) as u32;
            let leaf = (j % 64) as u8;
            verify_subtree_proof(
                &opened.cm,
                3,
                t_3,
                leaf,
                &d_i,
                wots_sig,
                auth_path,
                expected_root,
            )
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

pub(super) fn read_subsequent_chunk<R: Read>(
    opened: &Opened,
    stream: &mut FrameReader<R>,
    cur_roots: &mut [[u8; WOTS_N]; 4],
    i: u64,
    l_seen: u64,
    n_seen: u64,
    data: &mut ChunkBuf,
) -> Result<(u32, bool, u64, VerifyKind), Error> {
    let j = i - 1;
    let mut cert_buf = Zeroizing::new([0u8; SUBTREE_CERT_SIZE]);
    for (layer, stride) in [(1u8, 262_144u64), (2, 4_096), (3, 64)] {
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

    let mut hdr = Box::new(Zeroizing::new([0u8; CHUNK_HEADER_SIZE]));
    read_exact(stream, &mut **hdr)?;
    let OpenedChunkHeader {
        meta: meta_bytes,
        body_key,
        ..
    } = open_chunk_header(&opened.dem, &opened.cm, i, &mut hdr)?;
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
        let m = opened.header_len
            + next_l
            + n_seen * CHUNK_HEADER_SIZE as u64
            + total_certs(n_seen + 1) * SUBTREE_CERT_SIZE as u64
            + TRAILER_SIZE as u64;
        if m > MAX_MESSAGE_LEN || p_i > MAX_MESSAGE_LEN - m {
            return Err(Error::InvalidMessage);
        }
    }

    read_exact_growing(stream, len_i as usize, data)?;
    Ok((
        len_i,
        is_final_i,
        p_i,
        VerifyKind::Subsequent {
            meta,
            hdr,
            body_key,
            expected_root: cur_roots[3],
        },
    ))
}

fn drive_verify_multi<'a, 'scope, R: Read, F>(
    opened: &'scope Opened,
    stream: &mut FrameReader<R>,
    decrypt: bool,
    pipe: &mut Pipeline<'a, 'scope, VerifiedChunk, F>,
) -> Result<(u64, u64, u64), Error>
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

    let (mut l_seen, mut n_seen, mut i) = (u64::from(opened.len_0), 1u64, 1u64);
    let (mut final_pad, mut deferred_err) = (None, None);
    loop {
        let mut buf = pipe.acquire_buf()?;
        match read_subsequent_chunk(opened, stream, &mut cur_roots, i, l_seen, n_seen, &mut buf) {
            Ok((len_i, is_final_i, p_i, kind)) => {
                let index = i;
                l_seen += u64::from(len_i);
                n_seen += 1;
                i += 1;
                pipe.submit(index, move || {
                    let valid = verify_chunk(opened, decrypt, index, &kind, &mut buf);
                    Ok(VerifiedChunk { data: buf, valid })
                })?;
                if is_final_i {
                    final_pad = Some(p_i);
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
    Ok((l_seen, n_seen, final_pad.unwrap()))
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
        verify_padding(stream, &opened.dem, opened.p_0)?;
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
    let (l_seen, n_seen, p_last) = if workers == 1 {
        let mut pipe = Pipeline::sync(decrypt, 0, &mut on_ready);
        drive_verify_multi(opened, stream, decrypt, &mut pipe)?
    } else {
        rayon::in_place_scope(|scope| {
            let mut pipe = Pipeline::parallel(scope, workers, decrypt, 0, &mut on_ready);
            drive_verify_multi(opened, stream, decrypt, &mut pipe)
        })?
    };

    let b = l_seen
        + (n_seen - 1) * CHUNK_HEADER_SIZE as u64
        + total_certs(n_seen) * SUBTREE_CERT_SIZE as u64;
    let p_expected = opened.header_len + b + TRAILER_SIZE as u64 + p_last;
    verify_padding(stream, &opened.dem, p_last)?;

    let (p_trailer, l_trailer) =
        read_and_verify_trailer(&opened.dem, &opened.cm, &opened.trailer_pk, stream)?;
    if l_trailer != l_seen || p_trailer != p_expected || stream.has_trailing_byte()? {
        return Err(Error::InvalidMessage);
    }
    Ok(l_seen)
}
