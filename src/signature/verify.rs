//! Detached signature verification (§6.4).
mod range;
pub use range::{verify_range, verify_stream};

use std::{
    collections::{HashMap, HashSet},
    io::{self, Read, Write},
};

use super::{
    Flat,
    index::{left_count, read_field},
    matching_key, split, strip_index, transcript,
};
use crate::{
    Error, PublicKey, SEGMENT_SIZE,
    digest::{self, Hash, Salt, Tree, batch},
};

fn next_byte(input: &mut impl Read) -> io::Result<Option<u8>> {
    let mut buf = [0];
    loop {
        match input.read(&mut buf) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(buf[0])),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

struct Index<'a, R> {
    key: &'a PublicKey,
    salt: Salt,
    length: u64,
    input: R,
    outboard: u64,
    // Expected subtree hashes in reverse order of traversal.
    pending: Vec<(u64, Hash)>,
}

enum Candidate<'a, R> {
    Flat(Box<Flat>),
    Indexed(Index<'a, R>),
    Rejected,
}

impl<'a, R: Read> Candidate<'a, R> {
    fn read(signers: &'a [PublicKey], mut input: R) -> Result<Self, Error> {
        let flat = strip_index(&mut input)?;
        let Some(first) = next_byte(&mut input)? else {
            return Ok(Self::Flat(Box::new(flat)));
        };
        let (salt, sig) = split(&flat);
        let mut bytes = [0; 8];
        bytes[0] = first;
        read_field(&mut input, &mut bytes[1..])?;
        let length = u64::from_be_bytes(bytes);
        let mut root = [0; 64];
        read_field(&mut input, &mut root)?;
        let key = matching_key(signers, &transcript(salt, length, root), sig)
            .ok_or(Error::InvalidSignature)?;
        let mut pending = Vec::new();
        if length != 0 {
            pending.push((length.div_ceil(SEGMENT_SIZE as u64), root));
        } else if root != digest::empty(salt) {
            return Err(Error::InvalidSignature);
        }
        Ok(Self::Indexed(Index {
            key,
            salt: *salt,
            length,
            input,
            outboard: 0,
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

#[derive(Default)]
struct SaltState {
    leaves: Vec<Hash>,
    indexes: usize,
    // Only flat signatures need a bottom-up computation of the root.
    tree: Option<Tree>,
}

// Only signatures for the same file length can count together.
fn qualifying_length<'a>(
    mut indexes: impl Iterator<Item = (u64, &'a PublicKey)>,
    threshold: usize,
) -> Option<u64> {
    if threshold == 1 {
        return indexes.next().map(|(length, _)| length);
    }
    let mut lengths = HashMap::<u64, Vec<_>>::new();
    indexes.find_map(|(length, key)| {
        let keys = lengths.entry(length).or_default();
        if !keys.contains(&key) {
            keys.push(key);
        }
        (keys.len() == threshold).then_some(length)
    })
}

fn check_possible<R>(candidates: &[Candidate<'_, R>], threshold: usize) -> Result<(), Error> {
    if candidates.len() < threshold {
        return Err(Error::InvalidSignature);
    }
    if threshold == 1 {
        return Ok(());
    }
    // Each flat signature could still match a different key at EOF.
    let flat = candidates
        .iter()
        .filter(|c| matches!(c, Candidate::Flat(_)))
        .count();
    if flat < threshold {
        let indexes = candidates.iter().filter_map(|c| match c {
            Candidate::Indexed(index) => Some((index.length, index.key)),
            _ => None,
        });
        qualifying_length(indexes, threshold - flat).ok_or(Error::InvalidSignature)?;
    }
    Ok(())
}

fn validate(signers: &[PublicKey], count: usize, threshold: usize) -> Result<(), Error> {
    if signers.is_empty() {
        return Err(Error::InvalidKey);
    }
    if threshold == 0
        || threshold > count
        || (threshold > 1 && threshold > signers.iter().collect::<HashSet<_>>().len())
    {
        return Err(Error::InvalidSignature);
    }
    Ok(())
}

fn matches<'a>(
    mut results: impl ExactSizeIterator<Item = Option<&'a PublicKey>>,
    threshold: usize,
    key_count: usize,
) -> Result<Vec<&'a PublicKey>, Error> {
    let mut keys = Vec::new();
    while let Some(result) = results.next() {
        if let Some(key) = result
            && !keys.contains(&key)
        {
            keys.push(key);
            if keys.len() == key_count {
                break;
            }
        }
        if keys.len() + results.len() < threshold {
            return Err(Error::InvalidSignature);
        }
    }
    if keys.len() < threshold {
        return Err(Error::InvalidSignature);
    }
    Ok(keys)
}

/// Verify flat or indexed signatures from separate readers in one file pass.
///
/// As in [`super::verify_many_with_staging`], keep `staging` private until
/// verification succeeds. Pass [`io::sink`] to discard the copy. Each input
/// ends at EOF. A malformed signature or index disqualifies only that input.
/// Verification can stop reading early if the threshold becomes impossible.
///
/// # Errors
/// As for [`super::verify_many_with_staging`]. An I/O error on any reader
/// fails the operation even when other signatures meet the threshold.
pub fn verify_readers<'a>(
    signers: &'a [PublicKey],
    file: impl Read,
    signatures: &mut [impl Read],
    threshold: usize,
    mut staging: impl Write,
) -> Result<Vec<&'a PublicKey>, Error> {
    validate(signers, signatures.len(), threshold)?;
    let mut candidates = Vec::new();
    let mut salts = HashMap::<Salt, SaltState>::new();
    for input in signatures {
        let candidate = match Candidate::read(signers, input) {
            Err(Error::InvalidSignature) => continue,
            result => result?,
        };
        match &candidate {
            Candidate::Flat(flat) => {
                salts
                    .entry(*split(flat).0)
                    .or_default()
                    .tree
                    .get_or_insert_default();
            }
            Candidate::Indexed(index) => {
                salts.entry(index.salt).or_default().indexes += 1;
            }
            Candidate::Rejected => unreachable!(),
        }
        candidates.push(candidate);
    }
    check_possible(&candidates, threshold)?;

    let mut first = 0;
    let length = batch::batches(digest::batch_size(), file, u64::MAX, |bytes| {
        for (salt, state) in &mut salts {
            digest::leaves(salt, first, bytes, &mut state.leaves);
            if let Some(tree) = &mut state.tree {
                tree.update(salt, &state.leaves, &mut io::sink())?;
            }
        }
        let mut rejected = false;
        for candidate in &mut candidates {
            if let Candidate::Indexed(index) = candidate {
                let state = salts.get_mut(&index.salt).unwrap();
                for &hash in &state.leaves {
                    match index.check_leaf(hash) {
                        Ok(()) => (),
                        Err(Error::InvalidSignature) => {
                            state.indexes -= 1;
                            *candidate = Candidate::Rejected;
                            rejected = true;
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        if rejected {
            candidates.retain(|c| !matches!(c, Candidate::Rejected));
            check_possible(&candidates, threshold)?;
            salts.retain(|_, state| state.indexes > 0 || state.tree.is_some());
        }
        first += bytes.len().div_ceil(SEGMENT_SIZE) as u64;
        staging.write_all(bytes)?;
        Ok(())
    })?;
    let mut roots = HashMap::new();
    for (salt, state) in salts {
        if let Some(tree) = state.tree {
            roots.insert(salt, tree.root(&salt, &mut io::sink())?);
        }
    }
    for candidate in &mut candidates {
        if let Candidate::Indexed(index) = candidate {
            match index.finish(length) {
                Ok(()) => (),
                Err(Error::InvalidSignature) => *candidate = Candidate::Rejected,
                Err(e) => return Err(e),
            }
        }
    }
    let results = candidates.iter().map(|candidate| match candidate {
        Candidate::Flat(flat) => {
            let (salt, sig) = split(flat);
            matching_key(signers, &transcript(salt, length, roots[salt]), sig)
        }
        Candidate::Indexed(index) => Some(index.key),
        Candidate::Rejected => None,
    });
    let keys = matches(results, threshold, signers.len())?;
    staging.flush()?;
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretKey;
    #[test]
    fn verification_stops_only_when_the_result_is_decided() {
        let a = SecretKey::from_seed(&[1; 32]).unwrap().public_key();
        let b = SecretKey::from_seed(&[2; 32]).unwrap().public_key();
        let check = |n: usize| -> Option<&PublicKey> {
            match n {
                0 => None,
                1 => Some(&b),
                2 => Some(&a),
                _ => panic!("unnecessary signature check"),
            }
        };
        assert_eq!(
            matches([1, 2, 3].into_iter().map(check), 1, 2).unwrap(),
            [&b, &a]
        );
        assert!(matches!(
            matches([0, 3].into_iter().map(check), 2, 2),
            Err(Error::InvalidSignature)
        ));
    }
}
