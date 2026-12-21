//! Message header and signed manifest (§§5.2, 5.4, 6).
use std::io::{self, Read, Seek, SeekFrom, Write};

use rayon::prelude::*;
use verified_garbage::{aead::aes_gcm::AesGcm, hashes::sha512::Sha512, kdf::hkdf::Hkdf};
use zeroize::Zeroizing;

use crate::{
    Error, Identities, MAX_RECIPIENTS, PublicKey, SecretKey,
    dem::Dem,
    keys::hkdf_expand,
    layout::{Body, NODE_SIZE, PREFIX, RECIPIENT_ENTRY_SIZE, header_len, padding_len},
    signature::ML_DSA_SIGNATURE_SIZE,
    signcryption::read_at_least,
    tree,
};

mod recipients;

const MESSAGE: &[u8] = b"actual-trash-v1 message";
const CONTEXT: &[u8] = b"actual-trash-v1 signcryption";
const NONCE: &[u8; 12] = &[0; 12];
const METADATA: usize = 8 + 8 + 2;
const MANIFEST: usize = METADATA + ML_DSA_SIGNATURE_SIZE + AesGcm::TAG_SIZE;
const BATCH: usize = 128;
const _: () = assert!(64 + MANIFEST == PREFIX);

struct MessageKeys {
    cm: [u8; 64],
    stream: Zeroizing<[u8; 32]>,
    manifest: Zeroizing<[u8; 32]>,
}

impl MessageKeys {
    fn derive(hkdf: &Hkdf<Sha512>, sender: &PublicKey) -> Self {
        let mut info = [0; MESSAGE.len() + 64];
        info[..MESSAGE.len()].copy_from_slice(MESSAGE);
        info[MESSAGE.len()..].copy_from_slice(sender.hash());
        let material = hkdf_expand::<128>(hkdf, &info);
        Self {
            cm: material[..64].try_into().unwrap(),
            stream: Zeroizing::new(material[64..96].try_into().unwrap()),
            manifest: Zeroizing::new(material[96..].try_into().unwrap()),
        }
    }
}

// Both the wrapped secret and the manifest end with a 16-byte tag.
fn seal(key: &[u8; 32], aad: &[u8], bytes: &mut [u8]) {
    let (data, tag) = bytes.split_at_mut(bytes.len() - AesGcm::TAG_SIZE);
    let value = AesGcm::new(key)
        .unwrap()
        .encrypt_in_place(NONCE, aad, data)
        .unwrap();
    tag.copy_from_slice(&value);
}

fn open<'a>(key: &[u8; 32], aad: &[u8], bytes: &'a mut [u8]) -> Result<&'a [u8], Error> {
    let (data, tag) = bytes.split_at_mut(bytes.len() - AesGcm::TAG_SIZE);
    AesGcm::new(key)
        .unwrap()
        .decrypt_in_place(NONCE, aad, data, (&*tag).try_into().unwrap())
        .map_err(|_| Error::InvalidMessage)?;
    Ok(data)
}

fn digest(
    cm: &[u8; 64],
    region: &[u8; 64],
    metadata: &[u8; METADATA],
    root: &[u8; 64],
) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(b"actual-trash-v1 manifest");
    h.update(cm);
    h.update(region);
    h.update(metadata);
    h.update(root);
    h.finalize()
}

fn metadata(total: u64, length: u64, padded_recipient_count: usize) -> [u8; METADATA] {
    let mut bytes = [0; METADATA];
    bytes[..8].copy_from_slice(&total.to_be_bytes());
    bytes[8..16].copy_from_slice(&length.to_be_bytes());
    bytes[16..].copy_from_slice(&(padded_recipient_count as u16).to_be_bytes());
    bytes
}

fn manifest(
    keys: &MessageKeys,
    metadata: &[u8; METADATA],
    signature: &[u8; ML_DSA_SIGNATURE_SIZE],
) -> [u8; MANIFEST] {
    let mut bytes = [0; MANIFEST];
    bytes[..METADATA].copy_from_slice(metadata);
    bytes[METADATA..METADATA + ML_DSA_SIGNATURE_SIZE].copy_from_slice(signature);
    seal(&keys.manifest, &keys.cm, &mut bytes);
    bytes
}

/// A single-use reservation for the manifest. The signer and padded recipient
/// count are fixed before any plaintext is read.
pub(crate) struct Pending<'a> {
    base: u64,
    sender: &'a SecretKey,
    keys: MessageKeys,
    padded_recipient_count: usize,
    region: [u8; 64],
}

pub(crate) fn write<'a>(
    output: &mut (impl Write + Seek),
    sender: &'a SecretKey,
    recipients: &[PublicKey],
    padded_recipient_count: usize,
) -> Result<Pending<'a>, Error> {
    let header = header_len(padded_recipient_count)?;
    let assignment = recipients::assign(recipients, padded_recipient_count)?;
    let base = output.stream_position()?;
    base.checked_add(header).ok_or(Error::InvalidLength)?;
    let mut z = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *z).map_err(|_| Error::Randomness)?;
    let keys = MessageKeys::derive(&Hkdf::new(None, &*z), sender.as_ref());
    output.write_all(&keys.cm)?;
    output.seek(SeekFrom::Start(base + PREFIX as u64))?;
    let region = write_region(output, &assignment, &keys.cm, &z)?;
    Ok(Pending {
        base,
        sender,
        keys,
        padded_recipient_count,
        region,
    })
}

fn write_region(
    output: &mut impl Write,
    assignment: &[Option<&PublicKey>],
    cm: &[u8; 64],
    z: &[u8; 32],
) -> Result<[u8; 64], Error> {
    let mut region = Sha512::default();
    let mut emit = |bytes: &[u8]| -> Result<(), Error> {
        output.write_all(bytes)?;
        region.update(bytes);
        Ok(())
    };
    if assignment.len() < 4 {
        for &recipient in assignment {
            emit(&recipients::generate(recipient, cm, z)?)?;
        }
        return Ok(region.finalize());
    }

    let mut current = vec![[0; RECIPIENT_ENTRY_SIZE]; assignment.len().min(BATCH)];
    let mut batches = assignment.chunks(BATCH);
    if rayon::current_num_threads() == 1 {
        for batch in batches {
            for (recipient_entry, &recipient) in current.iter_mut().zip(batch) {
                *recipient_entry = recipients::generate(recipient, cm, z)?;
            }
            emit(current[..batch.len()].as_flattened())?;
        }
    } else {
        let generate = |out: &mut [[u8; RECIPIENT_ENTRY_SIZE]], batch: &[Option<&PublicKey>]| {
            out.par_iter_mut()
                .zip(batch)
                .try_for_each(|(recipient_entry, &recipient)| {
                    *recipient_entry = recipients::generate(recipient, cm, z)?;
                    Ok::<_, Error>(())
                })
        };
        generate(&mut current, batches.next().unwrap())?;
        // Keep ordered writes and hashing on the caller while Rayon fills
        // the next buffer. Only the final batch can be shorter.
        let mut next =
            vec![[0; RECIPIENT_ENTRY_SIZE]; (assignment.len() - current.len()).min(BATCH)];
        for batch in batches {
            next.truncate(batch.len());
            let mut generated = Ok(());
            rayon::in_place_scope(|scope| {
                scope.spawn(|_| generated = generate(&mut next, batch));
                emit(current.as_flattened())
            })?;
            generated?;
            std::mem::swap(&mut current, &mut next);
        }
        emit(current.as_flattened())?;
    }
    Ok(region.finalize())
}

impl Pending<'_> {
    pub(crate) fn dem(&self) -> Dem {
        Dem::new(&self.keys.stream)
    }

    /// Append the selected padding and complete the header after the tree.
    pub(crate) fn finish(
        self,
        output: &mut (impl Write + Seek),
        tree: &tree::Tree,
        padded_len: impl FnOnce(u64) -> u64,
    ) -> Result<(), Error> {
        let minimum = tree.body.minimum_message_len(self.padded_recipient_count)?;
        let total = padded_len(minimum);
        let padding = padding_len(minimum, total)?;
        let end = self.base.checked_add(total).ok_or(Error::InvalidLength)?;
        if output.stream_position()? != end - padding {
            return Err(Error::InvalidLength);
        }
        tree::write_padding(output, &tree.dem, padding)?;
        let metadata = metadata(
            total,
            tree.body.plaintext_len(),
            self.padded_recipient_count,
        );
        let d = digest(&self.keys.cm, &self.region, &metadata, &tree.root);
        let signature = Zeroizing::new(self.sender.sign_bytes(&d, CONTEXT)?);
        let sealed = manifest(&self.keys, &metadata, &signature);
        output.seek(SeekFrom::Start(self.base + 64))?;
        output.write_all(&sealed)?;
        output.seek(SeekFrom::Start(end))?;
        output.flush()?;
        Ok(())
    }
}

/// Only returned after sender verification. Prefix the remaining input with
/// retained.as_slice() for sequential traversal.
pub(crate) struct Opened {
    pub(crate) identities: Identities,
    pub(crate) total: u64,
    pub(crate) tree: tree::Tree,
    pub(crate) padding: u64,
    pub(crate) padded_recipient_count: usize,
    pub(crate) retained: Vec<u8>,
}

pub(crate) fn read(
    input: &mut impl Read,
    receivers: &[SecretKey],
    senders: &[PublicKey],
) -> Result<Opened, Error> {
    let mut reached_eof = false;
    let result = read_inner(
        |bytes, minimum| {
            let result = read_at_least(input, bytes, minimum);
            reached_eof = matches!(result, Err(Error::InvalidMessage));
            result
        },
        receivers,
        senders,
    );
    // Only the supplied frame boundary is trusted before verification.
    if !reached_eof && matches!(result, Err(Error::InvalidMessage)) {
        io::copy(input, &mut io::sink())?;
    }
    result
}

fn read_inner(
    mut read: impl FnMut(&mut [u8], usize) -> Result<usize, Error>,
    receivers: &[SecretKey],
    senders: &[PublicKey],
) -> Result<Opened, Error> {
    if receivers.is_empty() || senders.is_empty() {
        return Err(Error::InvalidMessage);
    }
    let mut cm = [0; 64];
    let mut sealed = Zeroizing::new([0; MANIFEST]);
    read(&mut cm, 64)?;
    read(&mut *sealed, MANIFEST)?;

    // Grow read-ahead from 1 to 8, 32 and 128 entries after misses. A pipe
    // only needs to supply enough bytes to complete one more entry.
    let mut batch = vec![0; RECIPIENT_ENTRY_SIZE];
    let mut partial = 0;
    let mut region = Sha512::default();
    let mut count = 0;
    let (index, (identities, keys), updated) = loop {
        let n = partial + read(&mut batch[partial..], RECIPIENT_ENTRY_SIZE - partial)?;
        let (candidates, tail) = batch[..n].as_chunks::<RECIPIENT_ENTRY_SIZE>();
        // A later speculative error cannot supersede an earlier match.
        let check = |(i, recipient_entry): (usize, &[u8; RECIPIENT_ENTRY_SIZE])| {
            recipients::find(recipient_entry, &cm, receivers, senders)
                .transpose()
                .map(|result| (i, result))
        };
        // Keep the prior hash state until we know the padded recipient count.
        let mut updated = region.clone();
        let found = if candidates.len() > 1 && rayon::current_num_threads() > 1 {
            let mut found = None;
            rayon::in_place_scope(|scope| {
                scope.spawn(|_| found = candidates.par_iter().enumerate().find_map_first(check));
                updated.update(candidates.as_flattened());
            });
            found
        } else {
            updated.update(candidates.as_flattened());
            candidates.iter().enumerate().find_map(check)
        };
        if let Some((i, result)) = found {
            batch.truncate(n);
            break (count + i, result?, updated);
        }
        count += candidates.len();
        if count == MAX_RECIPIENTS {
            return Err(Error::InvalidMessage);
        }
        region = updated;
        partial = tail.len();
        batch.copy_within(n - partial..n, 0);
        let next = (batch.len() / RECIPIENT_ENTRY_SIZE * 4).clamp(8, BATCH);
        batch.resize(next.min(MAX_RECIPIENTS - count) * RECIPIENT_ENTRY_SIZE, 0);
    };
    let plain = open(&keys.manifest, &cm, &mut *sealed)?;
    let (metadata, signature) = plain.split_first_chunk::<METADATA>().unwrap();
    let total = u64::from_be_bytes(metadata[..8].try_into().unwrap());
    let length = u64::from_be_bytes(metadata[8..16].try_into().unwrap());
    let padded_recipient_count =
        usize::from(u16::from_be_bytes(metadata[16..].try_into().unwrap()));
    if index >= padded_recipient_count {
        return Err(Error::InvalidMessage);
    }
    let body = Body::new(length).map_err(|_| Error::InvalidMessage)?;
    let padding = body
        .minimum_message_len(padded_recipient_count)
        .and_then(|minimum| padding_len(minimum, total))
        .map_err(|_| Error::InvalidMessage)?;
    // If the batch crossed into the body, replay just the signed prefix.
    // Otherwise only a trailing partial entry still needs hashing.
    let remaining = (padded_recipient_count - count) * RECIPIENT_ENTRY_SIZE;
    let used = remaining.min(batch.len());
    if used < batch.len() {
        region.update(&batch[..used]);
    } else {
        region = updated;
        region.update(batch.as_chunks::<RECIPIENT_ENTRY_SIZE>().1);
    }
    let mut retained = batch[used..].to_vec();
    let mut missing = remaining - used;
    while missing != 0 {
        let n = missing.min(batch.len());
        read(&mut batch[..n], n)?;
        region.update(&batch[..n]);
        missing -= n;
    }
    let root = if length == 0 {
        tree::empty()
    } else {
        if retained.len() < NODE_SIZE {
            let n = retained.len();
            retained.resize(NODE_SIZE, 0);
            read(&mut retained[n..], NODE_SIZE - n)?;
        }
        tree::node_hash(retained.first_chunk().unwrap())
    };
    let d = digest(&cm, &region.finalize(), metadata, &root);
    identities
        .sender
        .vk()
        .verify(&d, CONTEXT, signature.try_into().unwrap())
        .map_err(|_| Error::InvalidMessage)?;
    Ok(Opened {
        identities,
        total,
        tree: tree::Tree {
            body,
            dem: Dem::new(&keys.stream),
            root,
        },
        padding,
        padded_recipient_count,
        retained,
    })
}

#[cfg(test)]
mod tests;
