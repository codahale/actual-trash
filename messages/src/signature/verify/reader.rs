//! Seekable access to an indexed signed file (§7.3.1).
use std::{
    borrow::Borrow,
    io::{self, BufRead, Read, Seek, SeekFrom},
};

use super::{OpenedSignature, Verification, read_children, read_field};
use crate::{
    CHUNK_SIZE, Error, Identity,
    chunks::reader::{LeafBuffer, read_buffered},
    digest::{NODE_SIZE, Salt, TreeDomain, TreePath},
};

/// A seekable reader that authenticates signed file bytes on demand (§7.3.1).
///
/// The reader caches one verified 1 MiB leaf and its authenticated tree path.
/// Changes to cached data can go unnoticed until it is reloaded. Each reload
/// verifies the data against the original signed tree before releasing bytes.
/// Reads authenticate only the leaves and paths they visit. Use [`crate::verify_reader`]
/// to check the entire file and index, or [`crate::verify_range`] to hash a
/// contiguous range in parallel.
///
/// Seeking outside `0..=file_len` returns [`io::ErrorKind::InvalidInput`].
/// Reads report authentication failures as [`io::ErrorKind::InvalidData`].
pub struct VerifiedReader<F, I> {
    file: F,
    signature: I,
    base: u64,
    outboard: u64,
    length: u64,
    salt: Salt,
    path: TreePath,
    buffer: LeafBuffer,
}

impl<F: Read + Seek, I: Read + Seek> VerifiedReader<F, I> {
    /// Authenticate the indexed signature and both input lengths, returning
    /// the signed metadata and a reader positioned at byte zero. Each input
    /// extends from its current position to EOF. Opening reads no file data.
    ///
    /// # Examples
    ///
    /// ```
    /// use actual_trash_messages::{Identity, SigningKey87, VerifiedReader, sign_indexed};
    /// use std::io::{Cursor, Read, Seek, SeekFrom};
    ///
    /// let key = SigningKey87::from_seed(&[3; 32]).unwrap();
    /// let signers = [Identity::from(key.verifying_key())];
    /// let file = b"release notes".as_slice();
    /// let mut sig = Vec::new();
    /// sign_indexed(&key, file, Cursor::new(Vec::new()), &mut sig)?;
    /// let (metadata, mut reader) =
    ///     VerifiedReader::open(&signers, Cursor::new(file), Cursor::new(sig))?;
    /// assert_eq!(metadata.file_len, file.len() as u64);
    /// reader.seek(SeekFrom::End(-5))?;
    /// let mut suffix = [0; 5];
    /// reader.read_exact(&mut suffix)?;
    /// assert_eq!(&suffix, b"notes");
    /// # Ok::<(), actual_trash_messages::Error>(())
    /// ```
    ///
    /// # Errors
    /// Returns [`Error::InvalidSignature`] for flat or invalid signatures,
    /// unrecognized signers, or inconsistent lengths. I/O failures return
    /// [`Error::Io`], including [`io::ErrorKind::InvalidInput`] when either
    /// input starts past EOF.
    pub fn open<S: Borrow<Identity>>(
        signers: &[S],
        file: F,
        signature: I,
    ) -> Result<(Verification<'_, S>, Self), Error> {
        OpenedSignature::open_seekable(signers, signature)?.into_reader(file)
    }
}

impl<'a, S, I: Read + Seek> OpenedSignature<'a, S, I> {
    /// Open a seekable indexed file as in [VerifiedReader::open].
    pub fn into_reader<F: Read + Seek>(
        self,
        mut file: F,
    ) -> Result<(Verification<'a, S>, VerifiedReader<F, I>), Error> {
        let (index, base, outboard) = self.open_range(&mut file)?;
        let path = TreePath::new(index.root);
        let salt = index.salt;
        let (metadata, signature) = index.into_parts();
        let reader = VerifiedReader {
            file,
            signature,
            base,
            outboard,
            length: metadata.file_len,
            salt,
            path,
            buffer: LeafBuffer::new(false),
        };
        Ok((metadata, reader))
    }
}

impl<F: Read + Seek, I: Read + Seek> Read for VerifiedReader<F, I> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        read_buffered(self, buf)
    }
}

impl<F: Read + Seek, I: Read + Seek> BufRead for VerifiedReader<F, I> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.buffer.fill(self.length, |i, bytes| {
            let expected = self
                .path
                .expected_leaf(self.length, i, |_, _, node, hash| {
                    self.signature
                        .seek(SeekFrom::Start(self.outboard + node * NODE_SIZE))?;
                    read_children(&mut self.signature, &self.salt, hash)
                })?;
            let at = i * CHUNK_SIZE as u64;
            self.file.seek(SeekFrom::Start(self.base + at))?;
            bytes.resize((self.length - at).min(CHUNK_SIZE as u64) as usize, 0);
            read_field(&mut self.file, bytes)?;
            if TreeDomain::DETACHED.leaf(&self.salt, i, bytes) != expected {
                return Err(Error::InvalidSignature);
            }
            Ok(())
        })
    }

    fn consume(&mut self, amt: usize) {
        self.buffer.consume(amt, self.length);
    }
}

impl<F: Read + Seek, I: Read + Seek> Seek for VerifiedReader<F, I> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.buffer.seek(pos, self.length)
    }
}
