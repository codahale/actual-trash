//! Incremental output and authenticated ranges (§§6.4–6.4.1).
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};

use super::{Candidate, Index, matches, next_byte, qualifying_length, validate};
use crate::signature::index::{NODE_SIZE, left_count, read_field};
use crate::{
    Error, PublicKey, SEGMENT_SIZE,
    digest::{self, Hash},
};

const S: u64 = SEGMENT_SIZE as u64;

struct Group<'a, R> {
    indexes: Vec<Index<'a, R>>,
    threshold: usize,
    keys: Vec<&'a PublicKey>,
}

impl<'a, R: Read> Group<'a, R> {
    fn open(
        signers: &'a [PublicKey],
        signatures: impl ExactSizeIterator<Item = R>,
        threshold: usize,
    ) -> Result<Self, Error> {
        validate(signers, signatures.len(), threshold)?;
        let mut indexes = Vec::new();
        for reader in signatures {
            match Candidate::read(signers, reader) {
                Ok(Candidate::Indexed(index)) => indexes.push(index),
                Ok(_) | Err(Error::InvalidSignature) => (),
                Err(e) => return Err(e),
            }
        }
        Ok(Self {
            indexes,
            threshold,
            keys: Vec::new(),
        })
    }

    // Eliminate individual signatures permanently. Combining successful
    // paths from different signatures by the same key would allow switching
    // files midstream.
    fn check(
        &mut self,
        mut check: impl FnMut(&mut Index<'a, R>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let before = self.indexes.len();
        let mut result = Ok(());
        self.indexes.retain_mut(|index| {
            if result.is_err() {
                return false;
            }
            match check(index) {
                Ok(()) => true,
                Err(Error::InvalidSignature) => false,
                Err(e) => {
                    result = Err(e);
                    false
                }
            }
        });
        result?;
        // The first successful check establishes a nonempty key list.
        // Removing an index can change key order even if every key survives.
        if self.keys.is_empty() || self.indexes.len() != before {
            self.keys = matches(
                self.indexes.iter().map(|index| Some(index.key)),
                self.threshold,
                self.indexes.len(),
            )?;
        }
        Ok(())
    }

    fn copy(
        &mut self,
        file: &mut impl Read,
        size: u64,
        range: std::ops::Range<u64>,
        output: &mut impl Write,
        mut check: impl FnMut(&mut Index<'a, R>, u64, Hash) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut buffer = zeroize::Zeroizing::new(vec![0; size.min(S) as usize]);
        let mut hashes = HashMap::new();
        let result = (range.start / S..range.end.div_ceil(S)).try_for_each(|i| {
            let at = i * S;
            let bytes = &mut buffer[..(size - at).min(S) as usize];
            read_field(file, bytes)?;
            hashes.clear();
            self.check(|index| {
                let hash = *hashes
                    .entry(index.salt)
                    .or_insert_with(|| digest::leaf(&index.salt, i, bytes));
                check(index, i, hash)
            })?;
            let from = range.start.saturating_sub(at) as usize;
            let to = (range.end - at).min(S) as usize;
            output.write_all(&bytes[from..to])?;
            Ok(())
        });
        // Let Zeroizing wipe the whole allocation in bulk, including on error.
        buffer.clear();
        result
    }
}

impl<R: Read + Seek> Index<'_, R> {
    fn path(&mut self, mut i: u64, actual: Hash) -> Result<(), Error> {
        let (mut leaves, mut expected) = self.pending[0];
        let mut pos = self.outboard;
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

/// Verify a range of the signed file, writing just the requested bytes.
/// Each input starts at its current position and extends to EOF. Only
/// indexed signatures count. An omitted length means through EOF.
///
/// The returned keys authenticate the entire range. Unvisited file bytes
/// and subtrees are unchecked. A failure may follow a verified prefix.
///
/// # Errors
/// Returns [`Error::InvalidLength`] for an out-of-bounds range, or the
/// verification and I/O errors described in [`super::verify_readers`].
pub fn verify_range<'a>(
    signers: &'a [PublicKey],
    mut file: impl Read + Seek,
    signatures: &mut [impl Read + Seek],
    threshold: usize,
    offset: u64,
    length: Option<u64>,
    mut output: impl Write,
) -> Result<Vec<&'a PublicKey>, Error> {
    let mut group = Group::open(signers, signatures.iter_mut(), threshold)?;
    let base = file.stream_position()?;
    let size = file
        .seek(SeekFrom::End(0))?
        .checked_sub(base)
        .ok_or(Error::InvalidLength)?;
    group.check(|index| {
        index.outboard = index.input.stream_position()?;
        let end = index.input.seek(SeekFrom::End(0))?;
        let pairs = size.div_ceil(S).saturating_sub(1);
        if index.length != size || end.checked_sub(index.outboard) != Some(pairs * NODE_SIZE) {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    })?;
    let remaining = size.checked_sub(offset).ok_or(Error::InvalidLength)?;
    let len = length.unwrap_or(remaining);
    if len > remaining {
        return Err(Error::InvalidLength);
    }
    if len > 0 {
        let start = offset / S;
        file.seek(SeekFrom::Start(base + start * S))?;
        group.copy(
            &mut file,
            size,
            offset..offset + len,
            &mut output,
            |index, i, hash| index.path(i, hash),
        )?;
    }
    output.flush()?;
    Ok(group.keys)
}

/// Verify indexed signatures and copy authenticated leaves as they arrive.
///
/// Only indexed signatures count toward immediate release. Supply signatures
/// for one file. If several lengths independently meet the threshold, the
/// first to reach it in signature order determines the expected file length.
/// Use [`super::verify_readers`] to stage a copy with mixed signatures or to
/// defer choosing a length until EOF.
///
/// Each returned key covers the entire file. A later failure, including
/// trailing data at EOF, can follow output of authenticated bytes.
///
/// # Errors
/// Returns the errors described in [`super::verify_readers`], including
/// [`Error::InvalidSignature`] if too few indexed signatures qualify.
pub fn verify_stream<'a>(
    signers: &'a [PublicKey],
    mut file: impl Read,
    signatures: &mut [impl Read],
    threshold: usize,
    mut output: impl Write,
) -> Result<Vec<&'a PublicKey>, Error> {
    let mut group = Group::open(signers, signatures.iter_mut(), threshold)?;
    let lengths = group.indexes.iter().map(|index| (index.length, index.key));
    let size = qualifying_length(lengths, threshold).ok_or(Error::InvalidSignature)?;
    group.indexes.retain(|index| index.length == size);
    group.copy(&mut file, size, 0..size, &mut output, |index, _, hash| {
        index.check_leaf(hash)
    })?;
    if next_byte(&mut file)?.is_some() {
        return Err(Error::InvalidSignature);
    }
    group.check(|index| index.finish(size))?;
    output.flush()?;
    Ok(group.keys)
}
