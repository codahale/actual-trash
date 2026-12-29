//! Detached signature verification (§7.3).
mod range;
mod reader;
pub use range::{verify_range, verify_stream};
pub use reader::VerifiedReader;

use std::{
    borrow::Borrow,
    io::{self, Read, Write},
    ops::Range,
};

use super::{
    DETACHED_SIG_CTX, FLAT_SIGNATURE_SIZE, Flat, TAG_FLAT, TAG_INDEXED, Verification, find_signer,
    index::{read_field, read_header},
    split, transcript,
};
use crate::{
    CHUNK_SIZE, Error, Identity, VerifyingKey87, boxed,
    chunks::pipeline::Operation,
    digest::{self, Hash, Salt, TreeDomain, leaf_count, left_count},
    io_util::next_byte,
    keys::verify_bytes,
};

struct Index<'a, S, R> {
    key: &'a S,
    verifying_key: Box<VerifyingKey87>,
    salt: Salt,
    length: u64,
    root: Hash,
    input: R,
    // Expected subtree hashes in reverse order of traversal.
    pending: Vec<(u64, Hash)>,
}

enum Opened<'a, S, R> {
    Flat { key: &'a S, flat: Box<Flat> },
    Indexed(Index<'a, S, R>),
}

/// A detached signature opened once against a set of acceptable identities.
///
/// An indexed header authenticates the signer before any file bytes are read.
/// Check [Self::authenticated_signer] before choosing to release streamed or
/// ranged bytes. The file and outboard paths still require verification.
/// A flat signature can authenticate its signer only at EOF.
pub struct OpenedSignature<'a, S, R>(Opened<'a, S, R>);

impl<'a, S: Borrow<Identity>, R: Read> OpenedSignature<'a, S, R> {
    /// Parse a flat signature or authenticate an indexed header. Retain the
    /// original signature reader for subsequent index verification. For
    /// range reads use [Self::open_seekable] to diagnose starting past EOF.
    pub fn open(signers: &'a [S], input: R) -> Result<Self, Error> {
        Self::open_with(signers, input, |_| Ok(()))
    }

    /// Open as in [Self::open], returning [`Error::Io`] with
    /// [`io::ErrorKind::InvalidInput`] if the signature starts past EOF.
    pub fn open_seekable(signers: &'a [S], input: R) -> Result<Self, Error>
    where
        R: io::Seek,
    {
        Self::open_with(signers, input, |r| crate::io_util::seek_end(r).map(|_| ()))
    }

    fn open_with(
        signers: &'a [S],
        mut input: R,
        check_eof: impl FnOnce(&mut R) -> io::Result<()>,
    ) -> Result<Self, Error> {
        if signers.is_empty() {
            return Err(Error::InvalidSignature);
        }
        let mut flat = boxed::zeroed::<FLAT_SIGNATURE_SIZE>();
        // A position past EOF cannot supply even the prefix. Seek only
        // after a short read so valid opens need no extra seeks.
        match read_field(&mut input, &mut *flat) {
            Err(Error::InvalidSignature) => {
                check_eof(&mut input)?;
                return Err(Error::InvalidSignature);
            }
            result => result?,
        }
        let (tag, vk_bytes, salt, sig) = split(&flat);
        match tag {
            TAG_FLAT => {
                let key = find_signer(signers, vk_bytes)?;
                if next_byte(&mut input)?.is_some() {
                    return Err(Error::InvalidSignature);
                }
                Ok(Self(Opened::Flat { key, flat }))
            }
            TAG_INDEXED => {
                let key = find_signer(signers, vk_bytes)?;
                let verifying_key = Box::new(VerifyingKey87::from_bytes(vk_bytes));
                let (length, root) = read_header(&mut input, &verifying_key, salt, sig)?;
                Ok(Self(Opened::Indexed(Index {
                    key,
                    verifying_key,
                    salt: *salt,
                    length,
                    input,
                    root,
                    pending: Vec::new(),
                })))
            }
            _ => Err(Error::InvalidSignature),
        }
    }

    /// The matching signer after indexed header authentication, or `None`
    /// for a flat signature. Never exposes an unauthenticated signing key.
    pub fn authenticated_signer(&self) -> Option<&'a S> {
        match &self.0 {
            Opened::Flat { .. } => None,
            Opened::Indexed(index) => Some(index.key),
        }
    }
}

fn read_children(input: &mut impl Read, salt: &Salt, expected: Hash) -> Result<[Hash; 2], Error> {
    let mut pair = [[0; 64]; 2];
    read_field(input, pair.as_flattened_mut())?;
    if TreeDomain::DETACHED.node(salt, &pair) != expected {
        return Err(Error::InvalidSignature);
    }
    Ok(pair)
}

impl<'a, S, R: Read> Index<'a, S, R> {
    fn into_parts(self) -> (Verification<'a, S>, R) {
        (
            Verification {
                signer: self.key,
                verifying_key: *self.verifying_key,
                file_len: self.length,
            },
            self.input,
        )
    }

    fn finish(self, output: &mut impl Write) -> Result<Verification<'a, S>, Error> {
        output.flush()?;
        Ok(self.into_parts().0)
    }

    fn copy_all(
        mut self,
        mut file: impl Read,
        mut output: impl Write,
        streaming: bool,
    ) -> Result<Verification<'a, S>, Error> {
        if self.length != 0 {
            self.pending.push((leaf_count(self.length), self.root));
        }
        // Streaming releases the final partial leaf before checking EOF.
        // Staging checks EOF before writing that leaf.
        let stage_tail = !streaming && !self.length.is_multiple_of(CHUNK_SIZE as u64);
        self.copy_leaves(0..self.length, streaming, &mut output, |leaf| {
            read_field(&mut file, leaf)?;
            if stage_tail && leaf.len() < CHUNK_SIZE && next_byte(&mut file)?.is_some() {
                return Err(Error::InvalidSignature);
            }
            Ok(())
        })?;
        if (!stage_tail && next_byte(&mut file)?.is_some())
            || !self.pending.is_empty()
            || next_byte(&mut self.input)?.is_some()
        {
            return Err(Error::InvalidSignature);
        }
        self.finish(&mut output)
    }

    fn copy_leaves(
        &mut self,
        range: Range<u64>,
        streaming: bool,
        output: &mut impl Write,
        mut read_leaf: impl FnMut(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        const S: u64 = CHUNK_SIZE as u64;
        if range.is_empty() {
            return Ok(());
        }
        let length = self.length;
        let salt = self.salt;
        let first = range.start / S;
        let last = (range.end - 1) / S;
        let mut at = first * S;
        digest::hash_leaves(
            &salt,
            first,
            Operation::Indexed { streaming },
            &mut |i, buf| {
                buf.resize((length - i * S).min(S) as usize, 0);
                read_leaf(buf)?;
                Ok(i == last)
            },
            &mut |hash, leaf| {
                self.check_leaf(hash)?;
                let from = range.start.saturating_sub(at) as usize;
                let to = (range.end - at).min(S) as usize;
                output.write_all(&leaf[from..to])?;
                at += leaf.len() as u64;
                Ok(())
            },
        )
    }

    fn check_leaf(&mut self, actual: Hash) -> Result<(), Error> {
        let (mut leaves, mut hash) = self.pending.pop().ok_or(Error::InvalidSignature)?;
        while leaves > 1 {
            let [left, right] = read_children(&mut self.input, &self.salt, hash)?;
            let k = left_count(leaves);
            self.pending.push((leaves - k, right));
            (leaves, hash) = (k, left);
        }
        if hash != actual {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }
}

/// Verify a flat or indexed signature from a reader, copy the checked file
/// bytes to `staging` in one pass, and return the first matching signer
/// identity in `signers` along with the authenticated [`VerifyingKey87`] and
/// file length (§7.3).
///
/// For flat signatures, bytes are written to `staging` before the signature can
/// be checked at EOF; for indexed signatures, a later leaf or trailing byte can
/// still fail verification. Keep `staging` private until this function succeeds
/// (it flushes `staging` on success) and discard it on error. Pass [`std::io::sink`]
/// to check without saving a copy. An indexed signature (`tag == 1`) never
/// falls back to flat verification.
///
/// # Examples
///
/// ```
/// use actual_trash_messages::{Identity, SigningKey87, sign, verify_reader};
///
/// let key = SigningKey87::from_seed(&[3; 32]).unwrap();
/// let signers = [Identity::from(key.verifying_key())];
/// let file = b"release notes".as_slice();
/// let signature = sign(&key, file)?;
/// let mut verified = Vec::new();
/// let result = verify_reader(&signers, file, signature.as_slice(), &mut verified)?;
/// assert_eq!(*result.signer, signers[0]);
/// assert_eq!(result.verifying_key, *key.verifying_key());
/// assert_eq!(result.file_len, file.len() as u64);
/// assert_eq!(verified, b"release notes");
/// # Ok::<(), actual_trash_messages::Error>(())
/// ```
///
/// # Errors
/// Returns [`Error::InvalidSignature`] if `signers` is empty, the signature or
/// index is invalid, or no identity matches, [`Error::Io`] on a read, write, or
/// flush failure, or [`Error::InvalidLength`] for files larger than `u64::MAX`
/// bytes.
pub fn verify_reader<S: Borrow<Identity>>(
    signers: &[S],
    file: impl Read,
    signature: impl Read,
    staging: impl Write,
) -> Result<Verification<'_, S>, Error> {
    OpenedSignature::open(signers, signature)?.verify_reader(file, staging)
}

impl<'a, S, R: Read> OpenedSignature<'a, S, R> {
    /// Verify the whole file as in [crate::verify_reader]. Keep the staging
    /// destination private until this succeeds.
    pub fn verify_reader(
        self,
        mut file: impl Read,
        mut staging: impl Write,
    ) -> Result<Verification<'a, S>, Error> {
        match self.0 {
            Opened::Flat { key, flat } => {
                let (_, vk_bytes, salt, sig) = split(&flat);
                let (length, root) =
                    digest::build_detached(salt, &mut file, &mut io::sink(), &mut staging)?;
                let verifying_key = VerifyingKey87::from_bytes(vk_bytes);
                verify_bytes(
                    &verifying_key,
                    &transcript(salt, length, root),
                    DETACHED_SIG_CTX,
                    sig,
                )?;
                staging.flush()?;
                Ok(Verification {
                    signer: key,
                    verifying_key,
                    file_len: length,
                })
            }
            Opened::Indexed(index) => index.copy_all(file, staging, false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SigningKey87, sign};

    #[test]
    fn first_duplicate_signer_pointer_is_preserved() {
        let key = SigningKey87::from_seed(&[1; 32]).unwrap();
        let id = Identity::from(key.verifying_key());
        let signers = [id, id];
        let sig = sign(&key, b"hello".as_slice()).unwrap();
        let matched =
            verify_reader(&signers, b"hello".as_slice(), sig.as_slice(), io::sink()).unwrap();
        assert!(std::ptr::eq(matched.signer, &signers[0]));
        assert_eq!(matched.verifying_key, *key.verifying_key());
        assert_eq!(matched.file_len, 5);
    }
}
