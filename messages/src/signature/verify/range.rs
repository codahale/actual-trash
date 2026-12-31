//! Incremental output and authenticated ranges (§§7.3–7.3.1).
use std::{
    borrow::Borrow,
    io::{Read, Seek, SeekFrom, Write},
};

use super::{Index, Opened, OpenedSignature, Verification, read_children, read_field};
use crate::{
    CHUNK_SIZE, Error, Identity,
    digest::{NODE_SIZE, leaf_count, left_count, node_count},
};

const S: u64 = CHUNK_SIZE as u64;

impl<S, R: Read + Seek> Index<'_, S, R> {
    // Descend to the first requested subtree. Keep authenticated right siblings
    // on the same stack used by streaming verification.
    fn seek_leaf(&mut self, outboard: u64, mut skip: u64) -> Result<(), Error> {
        let (mut leaves, mut hash) = (leaf_count(self.length), self.root);
        if leaves > 1 {
            self.input.seek(SeekFrom::Start(outboard))?;
        }
        while skip > 0 {
            let [left, right] = read_children(&mut self.input, &self.salt, hash)?;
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

impl<'a, S, R: Read + Seek> OpenedSignature<'a, S, R> {
    pub(super) fn open_range(
        self,
        file: &mut (impl Read + Seek),
    ) -> Result<(Index<'a, S, R>, u64, u64), Error> {
        let Opened::Indexed(mut index) = self.0 else {
            return Err(Error::InvalidSignature);
        };
        let (base, size) = crate::io_util::seek_end(file)?;
        let outboard = index.input.stream_position()?;
        let end = index.input.seek(SeekFrom::End(0))?;
        let pairs = node_count(size);
        if index.length != size || end.checked_sub(outboard) != Some(pairs * NODE_SIZE) {
            return Err(Error::InvalidSignature);
        }
        Ok((index, base, outboard))
    }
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
/// The verifier may read ahead by up to eight intersecting leaves to hash
/// them in parallel. It checks and writes each leaf in order.
///
/// Within a call, authenticated subtree hashes are reused across adjacent
/// leaves. Changes to index bytes already checked may go unnoticed. Each
/// newly read node and file leaf is verified against the original signed tree
/// before releasing bytes from that leaf. A later failure can follow a verified
/// prefix. Success covers only the requested range and its paths.
///
/// # Errors
/// Returns [`Error::InvalidLength`] for an out-of-bounds range and [`Error::Io`]
/// with [`std::io::ErrorKind::InvalidInput`] for either input starting past EOF.
/// Other errors are described in [`super::verify_reader`].
pub fn verify_range<S: Borrow<Identity>>(
    signers: &[S],
    file: impl Read + Seek,
    signature: impl Read + Seek,
    offset: u64,
    length: Option<u64>,
    output: impl Write,
) -> Result<Verification<'_, S>, Error> {
    OpenedSignature::open_seekable(signers, signature)?.verify_range(file, offset, length, output)
}

impl<'a, S, R: Read + Seek> OpenedSignature<'a, S, R> {
    /// Verify and copy an indexed range as in [crate::verify_range].
    pub fn verify_range(
        self,
        file: impl Read + Seek,
        offset: u64,
        length: Option<u64>,
        output: impl Write,
    ) -> Result<Verification<'a, S>, Error> {
        self.verify_range_with(file, offset, length, |_| Ok(((), output)))
            .map(|(verified, ())| verified)
    }

    /// Verify a range as in [Self::verify_range], authorizing the signer
    /// after checking the signed header and both input lengths (§7.3.1 step 1).
    /// Supply the approval and writer together. A rejection prevents bounds
    /// checks, file reads and output.
    pub fn verify_range_with<T, W: Write, E: From<Error>>(
        self,
        mut file: impl Read + Seek,
        offset: u64,
        length: Option<u64>,
        authorize: impl FnOnce(&'a S) -> Result<(T, W), E>,
    ) -> Result<(Verification<'a, S>, T), E> {
        let (mut index, base, outboard) = self.open_range(&mut file)?;
        let (approval, mut output) = authorize(index.key)?;
        let size = index.length;
        let remaining = size.checked_sub(offset).ok_or(Error::InvalidLength)?;
        let len = length.unwrap_or(remaining);
        if len > remaining {
            return Err(Error::InvalidLength.into());
        }
        if len > 0 {
            let start = offset / S;
            file.seek(SeekFrom::Start(base + start * S))
                .map_err(Error::from)?;
            index.seek_leaf(outboard, start)?;
            index.copy_leaves(offset..offset + len, false, &mut output, |leaf| {
                read_field(&mut file, leaf)
            })?;
        }
        Ok((index.finish(&mut output)?, approval))
    }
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
/// use actual_trash_messages::{Identity, SigningKey87, sign_indexed, verify_stream};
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
/// # Ok::<(), actual_trash_messages::Error>(())
/// ```
///
/// # Errors
/// Returns the errors described in [`super::verify_reader`], including
/// [`Error::InvalidSignature`] if `signers` is empty or the signature is flat
/// or invalid.
pub fn verify_stream<S: Borrow<Identity>>(
    signers: &[S],
    file: impl Read,
    signature: impl Read,
    output: impl Write,
) -> Result<Verification<'_, S>, Error> {
    OpenedSignature::open(signers, signature)?.verify_stream(file, output)
}

impl<'a, S, R: Read> OpenedSignature<'a, S, R> {
    /// Stream an indexed file as in [crate::verify_stream]. A later failure
    /// can follow output of an authenticated prefix.
    pub fn verify_stream(
        self,
        file: impl Read,
        output: impl Write,
    ) -> Result<Verification<'a, S>, Error> {
        let Opened::Indexed(index) = self.0 else {
            return Err(Error::InvalidSignature);
        };
        index.copy_all(file, output, true)
    }
}
