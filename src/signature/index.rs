//! Emit the detached index in preorder from postorder scratch records.
use std::io::{self, Read, Seek, SeekFrom, Write};

use super::{FLAT_SIGNATURE_SIZE, Flat, TAG_FLAT, TAG_INDEXED, split};
use crate::{
    Error, LEAF_SIZE, boxed,
    digest::{self, Hash},
};

pub(super) const NODE_SIZE: u64 = 128;
const EMIT_BATCH_MIN_LEAVES: u64 = 16;
const EMIT_BATCH_MAX_LEAVES: u64 = 512;

pub(super) fn left_count(leaves: u64) -> u64 {
    debug_assert!(leaves > 1);
    1 << (leaves - 1).ilog2()
}

fn emit_buffered(nodes: &[u8], output: &mut impl Write, leaves: u64) -> io::Result<()> {
    if leaves <= 1 {
        return Ok(());
    }
    let parent_off = (leaves as usize - 2) * NODE_SIZE as usize;
    output.write_all(&nodes[parent_off..parent_off + NODE_SIZE as usize])?;
    let k = left_count(leaves);
    let left_bytes = (k as usize - 1) * NODE_SIZE as usize;
    emit_buffered(&nodes[..left_bytes], output, k)?;
    emit_buffered(&nodes[left_bytes..parent_off], output, leaves - k)
}

fn emit(
    scratch: &mut (impl Read + Seek),
    output: &mut impl Write,
    start: u64,
    leaves: u64,
) -> io::Result<()> {
    if leaves <= 1 {
        return Ok(());
    }
    if (EMIT_BATCH_MIN_LEAVES..=EMIT_BATCH_MAX_LEAVES).contains(&leaves) {
        let mut nodes = vec![0; (leaves as usize - 1) * NODE_SIZE as usize];
        scratch.seek(SeekFrom::Start(start))?;
        scratch.read_exact(&mut nodes)?;
        return emit_buffered(&nodes, output, leaves);
    }
    let mut pair = [0; NODE_SIZE as usize];
    scratch.seek(SeekFrom::Start(start + (leaves - 2) * NODE_SIZE))?;
    scratch.read_exact(&mut pair)?;
    output.write_all(&pair)?;
    let k = left_count(leaves);
    emit(scratch, output, start, k)?;
    emit(scratch, output, start + (k - 1) * NODE_SIZE, leaves - k)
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
    emit(
        &mut scratch,
        &mut output,
        0,
        length.div_ceil(LEAF_SIZE as u64),
    )?;
    output.flush()?;
    Ok(())
}

/// Rebuild an indexed signature from a flat signature and the signed file (§6.3).
///
/// Requires `flat[0] == 0` (flat encoding tag), writes leading tag `1`
/// followed by `vk ‖ salt ‖ σ ‖ u64(L) ‖ root ‖ outboard`, and flushes
/// `output` on success. This preserves the signature without verifying it; use
/// [`crate::verify`] to check the result.
///
/// # Errors
/// Returns [`Error::InvalidSignature`] if `flat[0] != 0`, [`Error::Io`] on I/O
/// failure, or [`Error::InvalidLength`] for files larger than `u64::MAX` bytes.
pub fn index_signature(
    flat: &[u8; FLAT_SIGNATURE_SIZE],
    file: impl Read,
    mut scratch: impl Read + Write + Seek,
    output: impl Write,
) -> Result<(), Error> {
    if flat[0] != TAG_FLAT {
        return Err(Error::InvalidSignature);
    }
    scratch.rewind()?;
    let (length, root) = digest::build(split(flat).2, file, &mut scratch)?;
    write(flat, length, &root, scratch, output)
}

/// Extract the [`FLAT_SIGNATURE_SIZE`]-byte flat signature from a flat or
/// indexed signature (§6.3).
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
        SigningKey256s, sign_indexed,
        vectors::{KEYS, SIGNATURES},
        verify,
    };
    use std::io::Cursor;

    #[test]
    fn rebuild_reference_indexes_and_strip_prefix() {
        let mut scratch = Cursor::new(Vec::new());
        let sk = SigningKey256s::from_seed(&KEYS.bytes("slh_seed"));
        let signers = [sk.verifying_key()];
        for vector in SIGNATURES {
            let file = vector.file();
            let flat = vector.bytes("flat");
            let mut indexed = Vec::new();
            index_signature(&flat, file.as_slice(), &mut scratch, &mut indexed).unwrap();
            verify(&signers, file.as_slice(), &indexed).unwrap();
            let expected = vector.field("indexed");
            assert_eq!(indexed.len() * 2, expected.len());
            for (i, byte) in indexed.iter().enumerate() {
                assert_eq!(
                    *byte,
                    u8::from_str_radix(&expected[2 * i..2 * i + 2], 16).unwrap()
                );
            }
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
        let key = SigningKey256s::from_seed(&KEYS.bytes("slh_seed"));
        let file = SIGNATURES.last().unwrap().file();
        let mut scratch = tempfile::tempfile().unwrap();
        let mut indexed = Vec::new();
        sign_indexed(&key, file.as_slice(), &mut scratch, &mut indexed).unwrap();
        let flat = strip_index(indexed.as_slice()).unwrap();
        verify(&[key.verifying_key()], file.as_slice(), &*flat).unwrap();
        let mut rebuilt = Vec::new();
        index_signature(&flat, file.as_slice(), scratch, &mut rebuilt).unwrap();
        assert_eq!(indexed, rebuilt);
        assert!(matches!(
            index_signature(&flat, file.as_slice(), Cursor::new([0; 1]), io::sink()),
            Err(Error::Io(_))
        ));

        let mut bad_tag = flat;
        bad_tag[0] = TAG_INDEXED;
        assert!(matches!(
            index_signature(
                &bad_tag,
                file.as_slice(),
                Cursor::new(Vec::new()),
                io::sink()
            ),
            Err(Error::InvalidSignature)
        ));
        bad_tag[0] = 2;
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

        for leaves in [15u64, 16, 17, 31, 32, 33, 512, 513, 530] {
            let mut records = vec![0u8; (leaves as usize - 1) * NODE_SIZE as usize];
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
            emit(&mut Cursor::new(&records), &mut fast, 0, leaves).unwrap();
            unbatched(&mut Cursor::new(&records), &mut expected, 0, leaves).unwrap();
            assert_eq!(fast, expected, "leaves={leaves}");
        }
    }
}
