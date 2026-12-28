//! Detached signature verification (§7.3).
mod range;
pub use range::{verify_range, verify_stream};

use std::{
    borrow::Borrow,
    io::{Read, Write},
};

use super::{
    DETACHED_SIG_CTX, FLAT_SIGNATURE_SIZE, Flat, TAG_FLAT, TAG_INDEXED, Verification, find_signer,
    index::read_field, split, transcript,
};
use crate::{
    Error, Identity, VerifyingKey87, boxed,
    digest::{self, Hash, Salt, Tree, TreeDomain, batch, leaf_count, left_count},
    io_util::next_byte,
    keys::verify_bytes,
};

struct Index<'a, S, R> {
    key: &'a S,
    verifying_key: Box<VerifyingKey87>,
    salt: Salt,
    length: u64,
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
                let mut bytes = [0; 8];
                read_field(&mut input, &mut bytes)?;
                let length = u64::from_be_bytes(bytes);
                let mut root = [0; 64];
                read_field(&mut input, &mut root)?;
                let verifying_key = Box::new(VerifyingKey87::from_bytes(vk_bytes));
                verify_bytes(
                    &verifying_key,
                    &transcript(salt, length, root),
                    DETACHED_SIG_CTX,
                    sig,
                )?;
                let mut pending = Vec::new();
                if length != 0 {
                    pending.push((leaf_count(length), root));
                } else if root != TreeDomain::DETACHED.empty(salt) {
                    return Err(Error::InvalidSignature);
                }
                Ok(Self::Indexed(Index {
                    key,
                    verifying_key,
                    salt: *salt,
                    length,
                    input,
                    pending,
                }))
            }
            _ => Err(Error::InvalidSignature),
        }
    }
}

impl<S, R: Read> Index<'_, S, R> {
    fn children(&mut self, expected: Hash) -> Result<[Hash; 2], Error> {
        let mut pair = [[0; 64]; 2];
        read_field(&mut self.input, pair.as_flattened_mut())?;
        if TreeDomain::DETACHED.node(&self.salt, &pair) != expected {
            return Err(Error::InvalidSignature);
        }
        Ok(pair)
    }

    fn finish(&mut self, length: u64) -> Result<(), Error> {
        if self.length != length
            || !self.pending.is_empty()
            || next_byte(&mut self.input)?.is_some()
        {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }

    fn check_leaf(&mut self, actual: Hash) -> Result<(), Error> {
        let (mut leaves, mut hash) = self.pending.pop().ok_or(Error::InvalidSignature)?;
        while leaves > 1 {
            let [left, right] = self.children(hash)?;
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
            let mut tree = Tree::new(TreeDomain::DETACHED, salt);
            let mut hashes = Vec::new();
            let mut first = 0u64;
            let length = batch::batches(digest::batch_size, file, |bytes| {
                digest::detached_leaves(salt, first, bytes, &mut hashes);
                tree.update(&hashes, |_| Ok(()))?;
                first += hashes.len() as u64;
                staging.write_all(bytes)?;
                Ok(())
            })?;
            let root = tree.root(|_| Ok(()))?;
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
        Opened::Indexed(mut index) => {
            let mut hashes = Vec::new();
            let mut first = 0u64;
            let bound = index.length.saturating_add(1);
            let length = batch::batches(digest::batch_size, (&mut file).take(bound), |bytes| {
                digest::detached_leaves(&index.salt, first, bytes, &mut hashes);
                for &hash in &hashes {
                    index.check_leaf(hash)?;
                }
                first += hashes.len() as u64;
                staging.write_all(bytes)?;
                Ok(())
            })?;
            if index.length == u64::MAX && next_byte(&mut file)?.is_some() {
                return Err(Error::InvalidSignature);
            }
            index.finish(length)?;
            staging.flush()?;
            Ok(Verification {
                signer: index.key,
                verifying_key: *index.verifying_key,
                file_len: length,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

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
