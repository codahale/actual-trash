//! Incremental output and authenticated ranges (§§7.3–7.3.1).
use std::{
    borrow::Borrow,
    io::{Read, Seek, SeekFrom, Write},
};

use super::{Index, Opened, Verification, next_byte};
use crate::{
    CHUNK_SIZE, Error, Identity,
    digest::{NODE_SIZE, TreeDomain, left_count, node_count},
    signature::index::read_field,
};

const S: u64 = CHUNK_SIZE as u64;

impl<S, R: Read + Seek> Index<'_, S, R> {
    // Descend to the first requested subtree. Keep authenticated right siblings
    // on the same stack used by streaming verification.
    fn seek_leaf(&mut self, outboard: u64, mut skip: u64) -> Result<(), Error> {
        let (mut leaves, mut hash) = self.pending.pop().ok_or(Error::InvalidSignature)?;
        if leaves > 1 {
            self.input.seek(SeekFrom::Start(outboard))?;
        }
        while skip > 0 {
            let [left, right] = self.children(hash)?;
            let k = left_count(leaves);
            if skip < k {
                self.pending.push((leaves - k, right));
                (leaves, hash) = (k, left);
            } else {
                // Skip k - 1 pairs unless the right child is the final leaf.
                // The outboard is at most (2^44 - 1) * 128 bytes.
                if k > 1 && leaves - k > 1 {
                    self.input.seek_relative(((k - 1) * NODE_SIZE) as i64)?;
                }
                skip -= k;
                (leaves, hash) = (leaves - k, right);
            }
        }
        self.pending.push((leaves, hash));
        Ok(())
    }
}

fn copy_range<S, R: Read>(
    index: &mut Index<'_, S, R>,
    file: &mut impl Read,
    range: std::ops::Range<u64>,
    output: &mut impl Write,
) -> Result<(), Error> {
    let size = index.length;
    let mut buffer = vec![0; size.min(S) as usize];
    (range.start / S..range.end.div_ceil(S)).try_for_each(|i| {
        let at = i * S;
        let bytes = &mut buffer[..(size - at).min(S) as usize];
        read_field(file, bytes)?;
        let hash = TreeDomain::DETACHED.leaf(&index.salt, i, bytes);
        index.check_leaf(hash)?;
        let from = range.start.saturating_sub(at) as usize;
        let to = (range.end - at).min(S) as usize;
        output.write_all(&bytes[from..to])?;
        Ok(())
    })
}

/// Verify a byte range of a signed file using an indexed signature, write only
/// the requested bytes to `output`, and return the first matching signer
/// identity in `signers` along with the authenticated [`crate::VerifyingKey87`]
/// and file length (§7.3.1).
///
/// Each input starts at its current position and extends to EOF. `offset` must
/// be at most the signed file length; an omitted `length` reads through EOF. A
/// zero-length range (including at EOF) succeeds after checking the signature,
/// file length, and index length without reading file data. `output` is flushed
/// on success.
///
/// Within a call, authenticated subtree hashes are reused across adjacent
/// leaves. Changes to index bytes already checked may go unnoticed. Each
/// newly read node and file leaf is verified against the original signed tree
/// before releasing bytes from that leaf. A later failure can follow a verified
/// prefix. Success covers only the requested range and its paths.
///
/// # Errors
/// Returns [`Error::InvalidLength`] for an out-of-bounds range or a `file`
/// starting past EOF, or the verification and I/O errors described in
/// [`super::verify_reader`].
pub fn verify_range<S: Borrow<Identity>>(
    signers: &[S],
    mut file: impl Read + Seek,
    signature: impl Read + Seek,
    offset: u64,
    length: Option<u64>,
    mut output: impl Write,
) -> Result<Verification<'_, S>, Error> {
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
    let pairs = node_count(size);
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
        index.seek_leaf(outboard, start)?;
        copy_range(&mut index, &mut file, offset..offset + len, &mut output)?;
    }
    output.flush()?;
    Ok(Verification {
        signer: index.key,
        verifying_key: *index.verifying_key,
        file_len: size,
    })
}

/// Verify an indexed signature, copy authenticated 1 MiB leaves to `output` as
/// they arrive, and return the first matching signer identity in `signers`
/// along with the authenticated [`crate::VerifyingKey87`] and file length (§7.3).
///
/// Flat signatures are rejected; use [`super::verify_reader`] to accept either
/// encoding with staging. `output` is flushed on success. A later failure,
/// including trailing data at EOF, can follow output of authenticated bytes.
///
/// # Examples
///
/// ```
/// use actual_trash::{Identity, SigningKey87, sign_indexed, verify_stream};
/// use std::io::Cursor;
///
/// let key = SigningKey87::from_seed(&[3; 32]).unwrap();
/// let signers = [Identity::from(key.verifying_key())];
/// let file = b"release notes".as_slice();
/// let mut indexed = Vec::new();
/// sign_indexed(&key, file, Cursor::new(Vec::new()), &mut indexed)?;
///
/// let mut verified = Vec::new();
/// let result = verify_stream(&signers, file, indexed.as_slice(), &mut verified)?;
/// assert_eq!(*result.signer, signers[0]);
/// assert_eq!(result.verifying_key, *key.verifying_key());
/// assert_eq!(result.file_len, file.len() as u64);
/// assert_eq!(verified, b"release notes");
/// # Ok::<(), actual_trash::Error>(())
/// ```
///
/// # Errors
/// Returns the errors described in [`super::verify_reader`], including
/// [`Error::InvalidSignature`] if `signers` is empty or the signature is flat
/// or invalid.
pub fn verify_stream<S: Borrow<Identity>>(
    signers: &[S],
    mut file: impl Read,
    signature: impl Read,
    mut output: impl Write,
) -> Result<Verification<'_, S>, Error> {
    let Opened::Indexed(mut index) = Opened::read(signers, signature)? else {
        return Err(Error::InvalidSignature);
    };
    let size = index.length;
    if size > 0 {
        copy_range(&mut index, &mut file, 0..size, &mut output)?;
    }
    if next_byte(&mut file)?.is_some() {
        return Err(Error::InvalidSignature);
    }
    index.finish(size)?;
    output.flush()?;
    Ok(Verification {
        signer: index.key,
        verifying_key: *index.verifying_key,
        file_len: size,
    })
}
