//! Detached signature verification (§6.4).
mod range;
pub use range::{verify_range, verify_stream};

use std::io::{self, Read, Write};

use super::{
    Flat, context, find_signer,
    index::{left_count, read_field},
    split, strip_index, transcript,
};
use crate::{
    Error, LEAF_SIZE, PublicKey,
    digest::{self, Hash, Salt, Tree, batch},
    io_util::next_byte,
};

struct Index<'a, R> {
    key: &'a PublicKey,
    salt: Salt,
    length: u64,
    input: R,
    // Expected subtree hashes in reverse order of traversal.
    pending: Vec<(u64, Hash)>,
}

enum Opened<'a, R> {
    Flat { key: &'a PublicKey, flat: Box<Flat> },
    Indexed(Index<'a, R>),
}

impl<'a, R: Read> Opened<'a, R> {
    fn read(signers: &'a [PublicKey], mut input: R) -> Result<Self, Error> {
        if signers.is_empty() {
            return Err(Error::InvalidKey);
        }
        let flat = strip_index(&mut input)?;
        let (pkh, salt, sig) = split(&flat);
        let key = find_signer(signers, pkh)?;
        let Some(first) = next_byte(&mut input)? else {
            return Ok(Self::Flat {
                key,
                flat: Box::new(flat),
            });
        };
        let mut bytes = [0; 8];
        bytes[0] = first;
        read_field(&mut input, &mut bytes[1..])?;
        let length = u64::from_be_bytes(bytes);
        let mut root = [0; 64];
        read_field(&mut input, &mut root)?;
        key.vk()
            .verify(&transcript(salt, length, root), &context(key), sig)
            .map_err(|_| Error::InvalidSignature)?;
        let mut pending = Vec::new();
        if length != 0 {
            pending.push((length.div_ceil(LEAF_SIZE as u64), root));
        } else if root != digest::empty(salt) {
            return Err(Error::InvalidSignature);
        }
        Ok(Self::Indexed(Index {
            key,
            salt: *salt,
            length,
            input,
            pending,
        }))
    }
}

impl<R: Read> Index<'_, R> {
    fn children(&mut self, expected: Hash) -> Result<[Hash; 2], Error> {
        let mut pair = [[0; 64]; 2];
        read_field(&mut self.input, pair.as_flattened_mut())?;
        if digest::node(&self.salt, &pair) != expected {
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
/// bytes to `staging` in one pass, and return the first matching key in
/// `signers`.
///
/// For flat signatures, bytes are written to `staging` before the signature can
/// be checked at EOF; for indexed signatures, a later leaf or trailing byte can
/// still fail verification. Keep `staging` private until this function succeeds
/// (it flushes `staging` on success) and discard it on error. Pass [`io::sink`]
/// to check without saving a copy. An invalid index is never retried as a flat
/// signature.
///
/// # Examples
///
/// ```
/// use actual_trash::{SecretKey, verify_reader};
///
/// let key = SecretKey::generate()?;
/// let signers = [key.public_key()];
/// let file = b"release notes".as_slice();
/// let signature = key.sign(file)?;
/// let mut verified = Vec::new();
/// let signer = verify_reader(&signers, file, signature.as_slice(), &mut verified)?;
/// assert_eq!(signer, &signers[0]);
/// assert_eq!(verified, b"release notes");
/// # Ok::<(), actual_trash::Error>(())
/// ```
///
/// # Errors
/// Returns [`Error::InvalidKey`] for an empty signer list,
/// [`Error::InvalidSignature`] if the signature or index is invalid or no key
/// matches, [`Error::Io`] on a read, write, or flush failure, or
/// [`Error::InvalidLength`] for files larger than `u64::MAX` bytes.
pub fn verify_reader(
    signers: &[PublicKey],
    mut file: impl Read,
    signature: impl Read,
    mut staging: impl Write,
) -> Result<&PublicKey, Error> {
    let opened = Opened::read(signers, signature)?;
    match opened {
        Opened::Flat { key, flat } => {
            let (_, salt, sig) = split(&flat);
            let mut tree = Tree::default();
            let mut hashes = Vec::new();
            let mut first = 0u64;
            let length = batch::batches(digest::batch_size, file, |bytes| {
                digest::leaves(salt, first, bytes, &mut hashes);
                tree.update(salt, &hashes, &mut io::sink())?;
                first += hashes.len() as u64;
                staging.write_all(bytes)?;
                Ok(())
            })?;
            let root = tree.root(salt, &mut io::sink())?;
            key.vk()
                .verify(&transcript(salt, length, root), &context(key), sig)
                .map_err(|_| Error::InvalidSignature)?;
            staging.flush()?;
            Ok(key)
        }
        Opened::Indexed(mut index) => {
            let mut hashes = Vec::new();
            let mut first = 0u64;
            let bound = index.length.saturating_add(1);
            let length = batch::batches(digest::batch_size, (&mut file).take(bound), |bytes| {
                digest::leaves(&index.salt, first, bytes, &mut hashes);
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
            Ok(index.key)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretKey;

    #[test]
    fn first_duplicate_signer_pointer_is_preserved() {
        let key = SecretKey::from_seed(&[1; 64]).unwrap();
        let pk = key.public_key();
        let signers = [pk.clone(), pk];
        let sig = key.sign(b"hello".as_slice()).unwrap();
        let matched =
            verify_reader(&signers, b"hello".as_slice(), sig.as_slice(), io::sink()).unwrap();
        assert!(std::ptr::eq(matched, &signers[0]));
    }
}
