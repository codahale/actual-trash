//! Emit the detached index in preorder from postorder scratch records.
use std::io::{self, Read, Seek, SeekFrom, Write};

use super::{
    DETACHED_SIG_CTX, FLAT_SIGNATURE_SIZE, Flat, TAG_FLAT, TAG_INDEXED, split, transcript,
};
use crate::{
    Error, VerifyingKey87, boxed,
    digest::{self, Hash, NODE_SIZE, Salt, TreeDomain, leaf_count, left_count, node_count},
    io_util::next_byte,
    keys::{MLDSA_SIGNATURE_SIZE, verify_bytes},
};

const EMIT_BATCH_LEAVES: std::ops::RangeInclusive<u64> = 16..=512;

// `start` counts postorder records in scratch or in the buffered subtree.
pub(crate) fn emit(
    scratch: &mut (impl Read + Seek),
    output: &mut impl Write,
    start: u64,
    leaves: u64,
    buffered: Option<&[[u8; NODE_SIZE as usize]]>,
) -> io::Result<()> {
    if leaves <= 1 {
        return Ok(());
    }
    let parent = start + leaves - 2;
    if let Some(nodes) = buffered {
        output.write_all(&nodes[parent as usize])?;
    } else if EMIT_BATCH_LEAVES.contains(&leaves) {
        let mut nodes = vec![[0; NODE_SIZE as usize]; leaves as usize - 1];
        scratch.seek(SeekFrom::Start(start * NODE_SIZE))?;
        scratch.read_exact(nodes.as_flattened_mut())?;
        return emit(scratch, output, 0, leaves, Some(&nodes));
    } else {
        let mut pair = [0; NODE_SIZE as usize];
        scratch.seek(SeekFrom::Start(parent * NODE_SIZE))?;
        scratch.read_exact(&mut pair)?;
        output.write_all(&pair)?;
    }
    if leaves > 2 {
        let k = left_count(leaves);
        emit(scratch, output, start, k, buffered)?;
        emit(scratch, output, start + k - 1, leaves - k, buffered)?;
    }
    Ok(())
}

pub(super) fn write(
    flat: &Flat,
    length: u64,
    root: &Hash,
    mut scratch: impl Read + Seek,
    mut output: impl Write,
) -> Result<(), Error> {
    output.write_all(&[TAG_INDEXED])?;
    output.write_all(&flat[1..])?;
    output.write_all(&length.to_be_bytes())?;
    output.write_all(root)?;
    emit(&mut scratch, &mut output, 0, leaf_count(length), None)?;
    output.flush()?;
    Ok(())
}

fn skip_exact(input: &mut impl Read, mut remaining: u64) -> Result<(), Error> {
    let mut buf = [0u8; 8192];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        match input.read(&mut buf[..want]) {
            Ok(0) => return Err(Error::InvalidSignature),
            Ok(n) => remaining -= n as u64,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(())
}

pub(super) fn read_header(
    input: &mut impl Read,
    verifying_key: &VerifyingKey87,
    salt: &Salt,
    sig: &[u8; MLDSA_SIGNATURE_SIZE],
) -> Result<(u64, Hash), Error> {
    let mut len_bytes = [0; 8];
    read_field(input, &mut len_bytes)?;
    let length = u64::from_be_bytes(len_bytes);
    let mut root = [0; 64];
    read_field(input, &mut root)?;
    if length == 0 && root != TreeDomain::DETACHED.empty(salt) {
        return Err(Error::InvalidSignature);
    }
    verify_bytes(
        verifying_key,
        &transcript(salt, length, root),
        DETACHED_SIG_CTX,
        sig,
    )?;
    Ok((length, root))
}

/// Rebuild an indexed signature from a flat (`tag == 0`) or indexed (`tag == 1`)
/// detached signature and the signed file (§7.1).
///
/// Accepts either encoding idempotently, rejecting any other leading tag. For a
/// flat signature, requires EOF immediately after byte [`FLAT_SIGNATURE_SIZE`].
/// For an indexed signature, requires a valid indexed header, exact total length
/// `7,324 + 128 * max(ceil(L_hdr / S) - 1, 0)`, and that `L` and `root`
/// recomputed from `file` match the header. In both cases verifies the embedded
/// `ML-DSA-87` signature under `vk_S` before emitting
/// `u8(1) ‖ vk_S ‖ salt ‖ σ ‖ u64(L) ‖ root ‖ outboard` and flushing `output`.
///
/// # Errors
/// Returns [`Error::InvalidSignature`] if the signature encoding, length,
/// embedded signature, or file hash is invalid, [`Error::Io`] on I/O failure,
/// or [`Error::InvalidLength`] for files larger than `u64::MAX` bytes.
pub fn index_signature(
    mut signature: impl Read,
    mut file: impl Read,
    mut scratch: impl Read + Write + Seek,
    output: impl Write,
) -> Result<(), Error> {
    let mut flat = boxed::zeroed::<FLAT_SIGNATURE_SIZE>();
    read_field(&mut signature, &mut *flat)?;
    let (tag, vk_bytes, salt, sig) = split(&flat);
    let verifying_key = VerifyingKey87::from_bytes(vk_bytes);

    match tag {
        TAG_FLAT => {
            if next_byte(&mut signature)?.is_some() {
                return Err(Error::InvalidSignature);
            }
            scratch.rewind()?;
            let (length, root) =
                digest::build_detached(salt, &mut file, &mut scratch, &mut io::sink())?;
            verify_bytes(
                &verifying_key,
                &transcript(salt, length, root),
                DETACHED_SIG_CTX,
                sig,
            )?;
            write(&flat, length, &root, scratch, output)
        }
        TAG_INDEXED => {
            let (l_hdr, root_hdr) = read_header(&mut signature, &verifying_key, salt, sig)?;
            let outboard_bytes = node_count(l_hdr)
                .checked_mul(NODE_SIZE)
                .ok_or(Error::InvalidSignature)?;
            skip_exact(&mut signature, outboard_bytes)?;
            if next_byte(&mut signature)?.is_some() {
                return Err(Error::InvalidSignature);
            }
            scratch.rewind()?;
            // Probe EOF separately so the bound also works at u64::MAX.
            let (length, root) = digest::build_detached(
                salt,
                &mut file.by_ref().take(l_hdr),
                &mut scratch,
                &mut io::sink(),
            )?;
            if length != l_hdr || root != root_hdr || next_byte(&mut file)?.is_some() {
                return Err(Error::InvalidSignature);
            }
            write(&flat, length, &root, scratch, output)
        }
        _ => Err(Error::InvalidSignature),
    }
}

/// Extract the [`FLAT_SIGNATURE_SIZE`]-byte flat signature from a flat or
/// indexed signature (§7.1).
///
/// Reads exactly [`FLAT_SIGNATURE_SIZE`] bytes, requires the leading encoding
/// tag to be `0` or `1`, rewrites the leading tag to `0` (flat), and leaves
/// any remaining bytes in `signature` unread. This does not verify the
/// signature or inspect the index.
///
/// # Errors
/// Returns [`Error::InvalidSignature`] for a short prefix or invalid encoding
/// tag, or [`Error::Io`] on a read error.
pub fn strip_index(mut signature: impl Read) -> Result<Box<[u8; FLAT_SIGNATURE_SIZE]>, Error> {
    let mut flat = boxed::zeroed::<FLAT_SIGNATURE_SIZE>();
    read_field(&mut signature, &mut *flat)?;
    if flat[0] != TAG_FLAT && flat[0] != TAG_INDEXED {
        return Err(Error::InvalidSignature);
    }
    flat[0] = TAG_FLAT;
    Ok(flat)
}

pub(super) fn read_field(input: &mut impl Read, field: &mut [u8]) -> Result<(), Error> {
    crate::io_util::read_exact(input, field).map_err(|e| match e {
        Error::InvalidMessage => Error::InvalidSignature,
        other => other,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Identity, SigningKey87, sign_indexed,
        vectors::{KEYS, SIGNATURES},
        verify,
    };
    use std::assert_matches;
    use std::io::Cursor;

    #[test]
    fn signed_empty_index_requires_the_empty_root() {
        let key = SigningKey87::from_seed(&[1; 32]).unwrap();
        let signers = [Identity::from(key.verifying_key())];
        let mut flat = crate::sign(&key, io::empty()).unwrap();
        let root = [0; 64];
        let msg = transcript(split(&flat).2, 0, root);
        let sig = crate::keys::sign_bytes(&key, &msg, DETACHED_SIG_CTX).unwrap();
        flat[crate::signature::SIG_OFFSET..].copy_from_slice(&*sig);
        let mut indexed = Vec::new();
        write(&flat, 0, &root, Cursor::new(Vec::new()), &mut indexed).unwrap();

        assert_matches!(
            verify(&signers, io::empty(), &indexed),
            Err(Error::InvalidSignature)
        );
        let mut scratch = Cursor::new(Vec::new());
        scratch.set_position(1);
        assert_matches!(
            index_signature(indexed.as_slice(), io::empty(), &mut scratch, io::sink()),
            Err(Error::InvalidSignature)
        );
        assert_eq!(scratch.position(), 1);
    }

    #[test]
    fn rebuild_reference_indexes_and_strip_prefix() {
        let mut scratch = Cursor::new(Vec::new());
        let sk = SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap();
        let signers = [Identity::from(sk.verifying_key())];
        for vector in SIGNATURES {
            let file = vector.file();
            let flat = vector.bytes::<FLAT_SIGNATURE_SIZE>("flat");
            let mut indexed = Vec::new();
            index_signature(flat.as_slice(), file.as_slice(), &mut scratch, &mut indexed).unwrap();
            verify(&signers, file.as_slice(), &indexed).unwrap();
            assert_eq!(indexed, vector.bytes_vec("indexed"));
            // Rebuilding from an already-indexed signature is idempotent (§7.1).
            let mut idempotent = Vec::new();
            index_signature(
                indexed.as_slice(),
                file.as_slice(),
                &mut scratch,
                &mut idempotent,
            )
            .unwrap();
            assert_eq!(idempotent, indexed);
            let mut input = indexed.as_slice();
            assert_eq!(*strip_index(&mut input).unwrap(), flat);
            assert_eq!(input, &indexed[FLAT_SIGNATURE_SIZE..]);
            assert!(matches!(
                strip_index(&flat[..FLAT_SIGNATURE_SIZE - 1]),
                Err(Error::InvalidSignature)
            ));
        }
    }

    #[test]
    fn sign_and_rebuild_from_a_pipe() {
        let key = SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap();
        let id = Identity::from(key.verifying_key());
        let file = SIGNATURES.last().unwrap().file();
        let mut scratch = tempfile::tempfile().unwrap();
        let mut indexed = Vec::new();
        sign_indexed(&key, file.as_slice(), &mut scratch, &mut indexed).unwrap();
        let flat = strip_index(indexed.as_slice()).unwrap();
        verify(&[id], file.as_slice(), &*flat).unwrap();

        let mut rebuilt = Vec::new();
        index_signature(flat.as_slice(), file.as_slice(), &mut scratch, &mut rebuilt).unwrap();
        assert_eq!(indexed, rebuilt);

        // Idempotent rebuild repairs corrupted outboard bytes when header, σ, length, and file match.
        let mut damaged_outboard = indexed.clone();
        *damaged_outboard.last_mut().unwrap() ^= 1;
        rebuilt.clear();
        index_signature(
            damaged_outboard.as_slice(),
            file.as_slice(),
            &mut scratch,
            &mut rebuilt,
        )
        .unwrap();
        assert_eq!(indexed, rebuilt);

        assert_matches!(
            index_signature(
                flat.as_slice(),
                file.as_slice(),
                Cursor::new([0; 1]),
                io::sink()
            ),
            Err(Error::Io(_))
        );

        let reject = |sig: &[u8], body: &[u8]| {
            let mut out = Vec::new();
            assert_matches!(
                index_signature(sig, body, Cursor::new(Vec::new()), &mut out),
                Err(Error::InvalidSignature)
            );
            assert!(out.is_empty());
        };

        // Trailing bytes on flat or indexed, truncation, bad tag, wrong file, and forged σ all fail.
        let mut flat_extra = flat.to_vec();
        flat_extra.push(0);
        reject(&flat_extra, file.as_slice());
        reject(&flat[..FLAT_SIGNATURE_SIZE - 1], file.as_slice());

        let mut indexed_extra = indexed.clone();
        indexed_extra.push(0);
        reject(&indexed_extra, file.as_slice());
        reject(&indexed[..indexed.len() - 1], file.as_slice());
        reject(&indexed[..FLAT_SIGNATURE_SIZE], file.as_slice());
        reject(&indexed[..FLAT_SIGNATURE_SIZE + 71], file.as_slice());

        // Mismatched file must fail verification before writing output.
        reject(flat.as_slice(), &file[..file.len() - 1]);
        reject(indexed.as_slice(), &file[..file.len() - 1]);
        let mut altered_file = file.clone();
        altered_file[0] ^= 1;
        reject(flat.as_slice(), altered_file.as_slice());
        reject(indexed.as_slice(), altered_file.as_slice());

        // Corrupted signature bytes must fail verification before writing output.
        let mut bad_sig_flat = flat.clone();
        bad_sig_flat[FLAT_SIGNATURE_SIZE - 1] ^= 1;
        reject(bad_sig_flat.as_slice(), file.as_slice());
        let mut bad_sig_indexed = indexed.clone();
        bad_sig_indexed[FLAT_SIGNATURE_SIZE - 1] ^= 1;
        reject(bad_sig_indexed.as_slice(), file.as_slice());

        // Invalid leading tag rejects in both index_signature and strip_index.
        let mut bad_tag = flat;
        bad_tag[0] = 2;
        reject(bad_tag.as_slice(), file.as_slice());
        assert!(matches!(
            strip_index(bad_tag.as_slice()),
            Err(Error::InvalidSignature)
        ));
    }

    #[test]
    fn batched_emit_matches_recursive_preorder_across_subtree_sizes() {
        fn unbatched(
            scratch: &mut (impl Read + Seek),
            output: &mut impl Write,
            start: u64,
            leaves: u64,
        ) -> io::Result<()> {
            if leaves <= 1 {
                return Ok(());
            }
            let mut pair = [0; NODE_SIZE as usize];
            scratch.seek(SeekFrom::Start(start + (leaves - 2) * NODE_SIZE))?;
            scratch.read_exact(&mut pair)?;
            output.write_all(&pair)?;
            let k = left_count(leaves);
            unbatched(scratch, output, start, k)?;
            unbatched(scratch, output, start + (k - 1) * NODE_SIZE, leaves - k)
        }

        for leaves in [
            0u64, 1, 2, 3, 15, 16, 17, 31, 32, 33, 511, 512, 513, 530, 1025,
        ] {
            let mut records = vec![0u8; leaves.saturating_sub(1) as usize * NODE_SIZE as usize];
            for (idx, chunk) in records
                .as_chunks_mut::<{ NODE_SIZE as usize }>()
                .0
                .iter_mut()
                .enumerate()
            {
                chunk[..8].copy_from_slice(&(idx as u64).to_be_bytes());
                chunk[NODE_SIZE as usize - 1] = (idx & 0xff) as u8;
            }
            let mut fast = Vec::new();
            let mut expected = Vec::new();
            emit(&mut Cursor::new(&records), &mut fast, 0, leaves, None).unwrap();
            unbatched(&mut Cursor::new(&records), &mut expected, 0, leaves).unwrap();
            assert_eq!(fast, expected, "leaves={leaves}");
        }
    }
}
