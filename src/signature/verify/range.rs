//! Incremental output and authenticated ranges (§§6.4–6.4.1).
use std::io::{Read, Seek, SeekFrom, Write};

use super::{Index, Opened, next_byte};
use crate::{
    Error, LEAF_SIZE, PublicKey,
    digest::{self, Hash},
    signature::index::{NODE_SIZE, left_count, read_field},
};

const S: u64 = LEAF_SIZE as u64;

impl<R: Read + Seek> Index<'_, R> {
    fn path(&mut self, outboard: u64, mut i: u64, actual: Hash) -> Result<(), Error> {
        let (mut leaves, mut expected) = self.pending[0];
        let mut pos = outboard;
        if leaves > 1 {
            self.input.seek(SeekFrom::Start(pos))?;
        }
        while leaves > 1 {
            let [left, right] = self.children(expected)?;
            let k = left_count(leaves);
            if i < k {
                // In preorder the left subtree immediately follows its parent.
                expected = left;
                leaves = k;
                pos += NODE_SIZE;
            } else {
                expected = right;
                leaves -= k;
                i -= k;
                if leaves > 1 {
                    pos += k * NODE_SIZE;
                    self.input.seek(SeekFrom::Start(pos))?;
                }
            }
        }
        if expected != actual {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }
}

fn copy_range<R: Read>(
    index: &mut Index<'_, R>,
    file: &mut impl Read,
    size: u64,
    range: std::ops::Range<u64>,
    output: &mut impl Write,
    mut check: impl FnMut(&mut Index<'_, R>, u64, Hash) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut buffer = vec![0; size.min(S) as usize];
    (range.start / S..range.end.div_ceil(S)).try_for_each(|i| {
        let at = i * S;
        let bytes = &mut buffer[..(size - at).min(S) as usize];
        read_field(file, bytes)?;
        let hash = digest::leaf(&index.salt, i, bytes);
        check(index, i, hash)?;
        let from = range.start.saturating_sub(at) as usize;
        let to = (range.end - at).min(S) as usize;
        output.write_all(&bytes[from..to])?;
        Ok(())
    })
}

/// Verify a byte range of a signed file using an indexed signature, write only
/// the requested bytes to `output`, and return the first matching key in
/// `signers`.
///
/// Each input starts at its current position and extends to EOF. `offset` must
/// be at most the signed file length; an omitted `length` reads through EOF. A
/// zero-length range (including at EOF) succeeds after checking the signature,
/// file length, and index length without reading file data. `output` is flushed
/// on success.
///
/// The returned key authenticates only the requested range and its tree path.
/// Unvisited file bytes and subtrees are unchecked, and a failure may follow a
/// verified prefix.
///
/// # Errors
/// Returns [`Error::InvalidLength`] for an out-of-bounds range, or the
/// verification and I/O errors described in [`super::verify_reader`].
pub fn verify_range(
    signers: &[PublicKey],
    mut file: impl Read + Seek,
    signature: impl Read + Seek,
    offset: u64,
    length: Option<u64>,
    mut output: impl Write,
) -> Result<&PublicKey, Error> {
    let Opened::Indexed(mut index) = Opened::read(signers, signature)? else {
        return Err(Error::InvalidSignature);
    };
    let base = file.stream_position()?;
    let size = file
        .seek(SeekFrom::End(0))?
        .checked_sub(base)
        .ok_or(Error::InvalidLength)?;
    let outboard = index.input.stream_position()?;
    let end = index.input.seek(SeekFrom::End(0))?;
    let pairs = size.div_ceil(S).saturating_sub(1);
    if index.length != size || end.checked_sub(outboard) != Some(pairs * NODE_SIZE) {
        return Err(Error::InvalidSignature);
    }
    let remaining = size.checked_sub(offset).ok_or(Error::InvalidLength)?;
    let len = length.unwrap_or(remaining);
    if len > remaining {
        return Err(Error::InvalidLength);
    }
    if len > 0 {
        let start = offset / S;
        file.seek(SeekFrom::Start(base + start * S))?;
        copy_range(
            &mut index,
            &mut file,
            size,
            offset..offset + len,
            &mut output,
            |idx, i, hash| idx.path(outboard, i, hash),
        )?;
    }
    output.flush()?;
    Ok(index.key)
}

/// Verify an indexed signature, copy authenticated 1 MiB leaves to `output` as
/// they arrive, and return the first matching key in `signers`.
///
/// Flat signatures are rejected; use [`super::verify_reader`] to accept either
/// encoding with staging. `output` is flushed on success. A later failure,
/// including trailing data at EOF, can follow output of authenticated bytes.
///
/// # Examples
///
/// ```
/// use actual_trash::{SecretKey, verify_stream};
/// use std::io::Cursor;
///
/// let key = SecretKey::generate()?;
/// let signers = [key.public_key()];
/// let file = b"release notes".as_slice();
/// let mut indexed = Vec::new();
/// key.sign_indexed(file, Cursor::new(Vec::new()), &mut indexed)?;
///
/// let mut verified = Vec::new();
/// let signer = verify_stream(&signers, file, indexed.as_slice(), &mut verified)?;
/// assert_eq!(signer, &signers[0]);
/// assert_eq!(verified, b"release notes");
/// # Ok::<(), actual_trash::Error>(())
/// ```
///
/// # Errors
/// Returns the errors described in [`super::verify_reader`], including
/// [`Error::InvalidSignature`] if the signature is flat or invalid.
pub fn verify_stream(
    signers: &[PublicKey],
    mut file: impl Read,
    signature: impl Read,
    mut output: impl Write,
) -> Result<&PublicKey, Error> {
    let Opened::Indexed(mut index) = Opened::read(signers, signature)? else {
        return Err(Error::InvalidSignature);
    };
    let size = index.length;
    if size > 0 {
        copy_range(
            &mut index,
            &mut file,
            size,
            0..size,
            &mut output,
            |idx, _, hash| idx.check_leaf(hash),
        )?;
    }
    if next_byte(&mut file)?.is_some() {
        return Err(Error::InvalidSignature);
    }
    index.finish(size)?;
    output.flush()?;
    Ok(index.key)
}
