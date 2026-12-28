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

impl<'a, S: Borrow<Identity>, R: Read> Opened<'a, S, R> {
    fn read(signers: &'a [S], mut input: R) -> Result<Self, Error> {
        if signers.is_empty() {
            return Err(Error::InvalidSignature);
        }
        let mut flat = boxed::zeroed::<FLAT_SIGNATURE_SIZE>();
        read_field(&mut input, &mut *flat)?;
        let (tag, vk_bytes, salt, sig) = split(&flat);
        match tag {
            TAG_FLAT => {
                let key = find_signer(signers, vk_bytes)?;
                if next_byte(&mut input)?.is_some() {
                    return Err(Error::InvalidSignature);
                }
                Ok(Self::Flat { key, flat })
            }
            TAG_INDEXED => {
                let key = find_signer(signers, vk_bytes)?;
                let verifying_key = Box::new(VerifyingKey87::from_bytes(vk_bytes));
                let (length, root) = read_header(&mut input, &verifying_key, salt, sig)?;
                Ok(Self::Indexed(Index {
                    key,
                    verifying_key,
                    salt: *salt,
                    length,
                    input,
                    root,
                    pending: Vec::new(),
                }))
            }
            _ => Err(Error::InvalidSignature),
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
        let mut at = range.start / S * S;
        let end = range.end.div_ceil(S).saturating_mul(S).min(self.length);
        let span = end - at;
        let batch = if streaming || span <= S {
            S
        } else {
            digest::batch_size() as u64
        };
        let mut buffer = vec![0; span.min(batch) as usize];
        let mut hashes = Vec::new();
        while at < range.end {
            let bytes = &mut buffer[..(end - at).min(batch) as usize];
            // Verify complete leaves before reporting a later read error.
            let mut filled = 0;
            let read: Result<(), Error> = bytes.chunks_mut(CHUNK_SIZE).try_for_each(|leaf| {
                read_leaf(leaf)?;
                filled += leaf.len();
                Ok(())
            });
            let bytes = &bytes[..filled];
            digest::detached_leaves(&self.salt, at / S, bytes, &mut hashes);
            for (leaf, &hash) in bytes.chunks(CHUNK_SIZE).zip(&hashes) {
                self.check_leaf(hash)?;
                let from = range.start.saturating_sub(at) as usize;
                let to = (range.end - at).min(S) as usize;
                output.write_all(&leaf[from..to])?;
                at += leaf.len() as u64;
            }
            read?;
        }
        Ok(())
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
/// use actual_trash::{Identity, SigningKey87, sign, verify_reader};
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
/// # Ok::<(), actual_trash::Error>(())
/// ```
///
/// # Errors
/// Returns [`Error::InvalidSignature`] if `signers` is empty, the signature or
/// index is invalid, or no identity matches, [`Error::Io`] on a read, write, or
/// flush failure, or [`Error::InvalidLength`] for files larger than `u64::MAX`
/// bytes.
pub fn verify_reader<S: Borrow<Identity>>(
    signers: &[S],
    mut file: impl Read,
    signature: impl Read,
    mut staging: impl Write,
) -> Result<Verification<'_, S>, Error> {
    let opened = Opened::read(signers, signature)?;
    match opened {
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
