//! Emit the detached index in preorder from postorder scratch records.
use std::io::{self, Read, Seek, SeekFrom, Write};

use super::{FLAT_SIGNATURE_SIZE, Flat, split};
use crate::{
    Error, SEGMENT_SIZE,
    digest::{self, Hash},
};

pub(super) const NODE_SIZE: u64 = 128;

pub(super) fn left_count(leaves: u64) -> u64 {
    debug_assert!(leaves > 1);
    1 << (leaves - 1).ilog2()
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
    // This subtree occupies leaves - 1 consecutive records, parent last.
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
    output.write_all(flat)?;
    output.write_all(&length.to_be_bytes())?;
    output.write_all(root)?;
    emit(
        &mut scratch,
        &mut output,
        0,
        length.div_ceil(SEGMENT_SIZE as u64),
    )?;
    output.flush()?;
    Ok(())
}

/// Rebuild an indexed signature from a flat signature and the signed file.
///
/// Reads the file once. As with [`crate::SecretKey::sign_indexed`], scratch
/// storage is overwritten from offset zero. This preserves the signature
/// without verifying it. Use [`crate::verify`] to check the result.
///
/// # Errors
/// Returns [`Error::Io`] on I/O failure or [`Error::InvalidLength`] for
/// files larger than `u64::MAX` bytes.
pub fn index_signature(
    flat: &[u8; FLAT_SIGNATURE_SIZE],
    file: impl Read,
    mut scratch: impl Read + Write + Seek,
    output: impl Write,
) -> Result<(), Error> {
    scratch.rewind()?;
    let (length, root) = digest::build(split(flat).1, file, &mut scratch)?;
    write(flat, length, &root, scratch, output)
}

/// Extract just the flat prefix. This does not verify the signature or
/// inspect the index. Verification never strips an invalid index implicitly.
///
/// # Errors
/// Returns [`Error::InvalidSignature`] for a short prefix or [`Error::Io`]
/// on a read error.
pub fn strip_index(mut signature: impl Read) -> Result<[u8; FLAT_SIGNATURE_SIZE], Error> {
    let mut flat = [0; FLAT_SIGNATURE_SIZE];
    read_field(&mut signature, &mut flat)?;
    Ok(flat)
}

// Distinguish a short field at the supplied boundary from a transport
// error, including UnexpectedEof returned by the reader itself.
pub(super) fn read_field(input: &mut impl Read, field: &mut [u8]) -> Result<(), Error> {
    crate::signcryption::read_exact(input, field).map_err(|e| match e {
        Error::InvalidMessage => Error::InvalidSignature,
        other => other,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        SecretKey,
        vectors::{KEYS, SIGNATURES},
        verify,
    };
    use std::io::Cursor;

    #[test]
    fn rebuild_reference_indexes_and_strip_prefix() {
        let mut scratch = Cursor::new(Vec::new());
        let signers = [SecretKey::from_seed(&KEYS.bytes("seed"))
            .unwrap()
            .public_key()];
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
            assert_eq!(strip_index(&mut input).unwrap(), flat);
            assert_eq!(input, &indexed[FLAT_SIGNATURE_SIZE..]);
            assert!(matches!(
                strip_index(&flat[..FLAT_SIGNATURE_SIZE - 1]),
                Err(Error::InvalidSignature)
            ));
        }
    }

    #[test]
    fn sign_and_rebuild_from_a_pipe() {
        let key = SecretKey::from_seed(&KEYS.bytes("seed")).unwrap();
        let file = SIGNATURES.last().unwrap().file();
        let mut scratch = tempfile::tempfile().unwrap();
        let mut indexed = Vec::new();
        key.sign_indexed(file.as_slice(), &mut scratch, &mut indexed)
            .unwrap();
        let flat = strip_index(indexed.as_slice()).unwrap();
        verify(&[key.public_key()], file.as_slice(), &flat).unwrap();
        let mut rebuilt = Vec::new();
        index_signature(&flat, file.as_slice(), scratch, &mut rebuilt).unwrap();
        assert_eq!(indexed, rebuilt);
        assert!(matches!(
            index_signature(&flat, file.as_slice(), Cursor::new([0; 1]), io::sink()),
            Err(Error::Io(_))
        ));
    }
}
