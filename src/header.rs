//! Message header, manifest and ordered recipient search (§§5.2, 5.4, 6).
use std::{
    collections::HashMap,
    io::{Read, Write},
};

use rayon::prelude::*;
use verified_garbage::{aead::aes_gcm::AesGcm, hashes::sha512::Sha512, kdf::hkdf::Hkdf};
use zeroize::Zeroizing;

use crate::{
    CHUNK_SIZE, Error, Identities, MAX_MESSAGE_LEN, MAX_RECIPIENTS, PublicKey, SecretKey, chunks,
    dem::Dem,
    keys::hkdf_expand,
    layout::{PREFIX, RECIPIENT_ENTRY_SIZE, header_len, padding_len},
    signature::ML_DSA_SIGNATURE_SIZE,
    signcryption::{FrameReader, read_at_least},
};

mod recipients;

const COMMITMENT_LABEL: &[u8] = b"actual-trash-v1 kdf:commitment";
const MESSAGE_LABEL: &[u8] = b"actual-trash-v1 kdf:message";
const REGION_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:recipients";
const HEADER_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:header";
const HEADER_SIG_CTX: &[u8] = b"actual-trash-v1 sig:header";
const NONCE: &[u8; 12] = &[0; 12];
pub(crate) const METADATA_SIZE: usize = 64 + 2 + 4 + 1 + 8 + 64;
pub(crate) const MANIFEST_SIZE: usize = METADATA_SIZE + ML_DSA_SIGNATURE_SIZE + AesGcm::TAG_SIZE;
const BATCH: usize = 128;

const _: () = assert!(METADATA_SIZE == 143);
const _: () = assert!(MANIFEST_SIZE == 4786);
const _: () = assert!(64 + MANIFEST_SIZE == PREFIX);

struct MessageKeys {
    cm: [u8; 64],
    stream: Zeroizing<[u8; 32]>,
    manifest: Zeroizing<[u8; 32]>,
}

impl MessageKeys {
    fn derive_cm(z: &[u8; 64], pkh_s: &[u8; 64]) -> [u8; 64] {
        let hkdf = Hkdf::<Sha512>::new(None, z);
        let mut info = [0; COMMITMENT_LABEL.len() + 64];
        info[..COMMITMENT_LABEL.len()].copy_from_slice(COMMITMENT_LABEL);
        info[COMMITMENT_LABEL.len()..].copy_from_slice(pkh_s);
        *hkdf_expand::<64>(&hkdf, &info)
    }

    fn derive_keys(z: &[u8; 64]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        let hkdf = Hkdf::<Sha512>::new(None, z);
        let material = hkdf_expand::<64>(&hkdf, MESSAGE_LABEL);
        (
            Zeroizing::new(material[..32].try_into().unwrap()),
            Zeroizing::new(material[32..].try_into().unwrap()),
        )
    }

    fn derive(z: &[u8; 64], sender: &PublicKey) -> Self {
        let hkdf = Hkdf::<Sha512>::new(None, z);
        let mut info = [0; COMMITMENT_LABEL.len() + 64];
        info[..COMMITMENT_LABEL.len()].copy_from_slice(COMMITMENT_LABEL);
        info[COMMITMENT_LABEL.len()..].copy_from_slice(sender.hash());
        let cm = *hkdf_expand::<64>(&hkdf, &info);
        let ka = hkdf_expand::<64>(&hkdf, MESSAGE_LABEL);
        Self {
            cm,
            stream: Zeroizing::new(ka[..32].try_into().unwrap()),
            manifest: Zeroizing::new(ka[32..].try_into().unwrap()),
        }
    }
}

pub(crate) fn seal_gcm(key: &[u8; 32], aad: &[u8], bytes: &mut [u8]) {
    let (data, tag) = bytes.split_at_mut(bytes.len() - AesGcm::TAG_SIZE);
    let value = AesGcm::new(key)
        .unwrap()
        .encrypt_in_place(NONCE, aad, data)
        .unwrap();
    tag.copy_from_slice(&value);
}

pub(crate) fn open_gcm<'a>(
    key: &[u8; 32],
    aad: &[u8],
    bytes: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    let (data, tag) = bytes.split_at_mut(bytes.len() - AesGcm::TAG_SIZE);
    AesGcm::new(key)
        .unwrap()
        .decrypt_in_place(NONCE, aad, data, (&*tag).try_into().unwrap())
        .map_err(|_| Error::InvalidMessage)?;
    Ok(data)
}

fn region_hasher() -> Sha512 {
    let mut h = Sha512::default();
    h.update(REGION_HASH_LABEL);
    h
}

fn header_digest(
    cm: &[u8; 64],
    region_digest: &[u8; 64],
    metadata_0: &[u8; METADATA_SIZE],
) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(HEADER_HASH_LABEL);
    h.update(cm);
    h.update(region_digest);
    h.update(metadata_0);
    h.finalize()
}

fn build_metadata_0(
    pkh_s: &[u8; 64],
    s: usize,
    len_0: u32,
    is_final: bool,
    p_if_final: u64,
    h_0: &[u8; 64],
) -> [u8; METADATA_SIZE] {
    let mut bytes = [0; METADATA_SIZE];
    bytes[..64].copy_from_slice(pkh_s);
    bytes[64..66].copy_from_slice(&(s as u16).to_be_bytes());
    bytes[66..70].copy_from_slice(&len_0.to_be_bytes());
    bytes[70] = u8::from(is_final);
    bytes[71..79].copy_from_slice(&p_if_final.to_be_bytes());
    bytes[79..143].copy_from_slice(h_0);
    bytes
}

fn seal_manifest(
    keys: &MessageKeys,
    metadata_0: &[u8; METADATA_SIZE],
    signature_0: &[u8; ML_DSA_SIGNATURE_SIZE],
) -> [u8; MANIFEST_SIZE] {
    let mut bytes = [0; MANIFEST_SIZE];
    bytes[..METADATA_SIZE].copy_from_slice(metadata_0);
    bytes[METADATA_SIZE..METADATA_SIZE + ML_DSA_SIGNATURE_SIZE].copy_from_slice(signature_0);
    seal_gcm(&keys.manifest, &keys.cm, &mut bytes);
    bytes
}

fn build_region(
    assignment: &[Option<&PublicKey>],
    cm: &[u8; 64],
    z: &[u8; 64],
) -> Result<(Vec<[u8; RECIPIENT_ENTRY_SIZE]>, [u8; 64]), Error> {
    let mut entries = vec![[0; RECIPIENT_ENTRY_SIZE]; assignment.len()];
    if assignment.len() >= 4 && rayon::current_num_threads() > 1 {
        entries
            .par_iter_mut()
            .zip(assignment)
            .try_for_each(|(entry, &recipient)| {
                *entry = recipients::generate(recipient, cm, z)?;
                Ok::<_, Error>(())
            })?;
    } else {
        for (entry, &recipient) in entries.iter_mut().zip(assignment) {
            *entry = recipients::generate(recipient, cm, z)?;
        }
    }
    let mut hasher = region_hasher();
    hasher.update(entries.as_flattened());
    Ok((entries, hasher.finalize()))
}

/// Sign and encrypt an entire message in a single pipe-to-pipe pass (§6.1).
pub(crate) fn encrypt_stream(
    sender: &SecretKey,
    recipients: &[PublicKey],
    padded_recipient_count: usize,
    padded_len: impl FnOnce(u64) -> u64,
    mut body: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let h = header_len(padded_recipient_count)?;
    let assignment = recipients::assign(recipients, padded_recipient_count)?;
    let mut z = Zeroizing::new([0; 64]);
    getrandom::fill(&mut *z).map_err(|_| Error::Randomness)?;
    let keys = MessageKeys::derive(&z, sender.as_ref());
    let (region, region_digest) = build_region(&assignment, &keys.cm, &z)?;
    let dem = Dem::new(&keys.stream);

    let mut chunk_buf = Zeroizing::new(Vec::new());
    let lookahead = chunks::read_chunk_with_lookahead(&mut body, None, &mut chunk_buf)?;

    let Some(carry) = lookahead else {
        dem.apply_chunk(0, &mut chunk_buf);
        let h_0 = chunks::first_chunk_hash(&chunk_buf);
        let minimum = h + chunk_buf.len() as u64;
        let total = padded_len(minimum);
        let pad = padding_len(minimum, total)?;
        let metadata_0 = build_metadata_0(
            sender.as_ref().hash(),
            padded_recipient_count,
            chunk_buf.len() as u32,
            true,
            pad,
            &h_0,
        );
        let d_0 = header_digest(&keys.cm, &region_digest, &metadata_0);
        let sig_0 = Zeroizing::new(sender.sign_bytes(&d_0, HEADER_SIG_CTX)?);
        let manifest = seal_manifest(&keys, &metadata_0, &sig_0);

        output.write_all(&keys.cm)?;
        output.write_all(&manifest)?;
        output.write_all(region.as_flattened())?;
        output.write_all(&chunk_buf)?;
        chunk_buf.clear();
        chunks::write_padding(&mut output, &dem, pad)?;
        output.flush()?;
        return Ok(());
    };

    let finish_chunk_0 = |data: &mut [u8]| -> Result<Box<[u8; MANIFEST_SIZE]>, Error> {
        dem.apply_chunk(0, data);
        let h_0 = chunks::first_chunk_hash(data);
        let metadata_0 = build_metadata_0(
            sender.as_ref().hash(),
            padded_recipient_count,
            CHUNK_SIZE as u32,
            false,
            0,
            &h_0,
        );
        let d_0 = header_digest(&keys.cm, &region_digest, &metadata_0);
        let sig_0 = Zeroizing::new(sender.sign_bytes(&d_0, HEADER_SIG_CTX)?);
        Ok(Box::new(seal_manifest(&keys, &metadata_0, &sig_0)))
    };

    chunks::ChunkWriter {
        sender,
        cm: &keys.cm,
        dem: &dem,
        header_len: h,
        region: region.as_flattened(),
    }
    .write_multi_chunk(
        finish_chunk_0,
        padded_len,
        body,
        carry,
        chunk_buf,
        &mut output,
    )
}

/// Verified header state returned only after `σ_0` passes (§6.2).
/// Prefix the remaining stream with `retained.as_slice()` for sequential reads.
pub(crate) struct Opened {
    pub(crate) identities: Identities,
    pub(crate) cm: [u8; 64],
    pub(crate) dem: Dem,
    #[cfg(test)]
    pub(crate) padded_recipient_count: usize,
    pub(crate) header_len: u64,
    pub(crate) len_0: u32,
    pub(crate) is_final_0: bool,
    pub(crate) p_0: u64,
    pub(crate) h_0: [u8; 64],
    pub(crate) retained: Vec<u8>,
}

pub(crate) fn read<R: Read>(
    input: &mut FrameReader<R>,
    receivers: &[SecretKey],
    senders: &[PublicKey],
) -> Result<Opened, Error> {
    if receivers.is_empty() || senders.is_empty() {
        return Err(Error::InvalidMessage);
    }
    let mut sender_map = HashMap::with_capacity(senders.len());
    for pk in senders {
        sender_map.entry(*pk.hash()).or_insert(pk);
    }

    let mut cm = [0; 64];
    let mut sealed = Zeroizing::new([0; MANIFEST_SIZE]);
    read_at_least(input, &mut cm, 64)?;
    read_at_least(input, &mut *sealed, MANIFEST_SIZE)?;

    // Grow read-ahead from 1 to 8, 32 and 128 entries after misses. A pipe
    // only needs to supply enough bytes to complete one more entry.
    let mut batch = vec![0; RECIPIENT_ENTRY_SIZE];
    let mut partial = 0;
    let mut region = region_hasher();
    let mut count = 0;
    let (index, matched, updated) = loop {
        let n =
            partial + read_at_least(input, &mut batch[partial..], RECIPIENT_ENTRY_SIZE - partial)?;
        let (candidates, tail) = batch[..n].as_chunks::<RECIPIENT_ENTRY_SIZE>();
        let check = |(i, entry): (usize, &[u8; RECIPIENT_ENTRY_SIZE])| {
            recipients::find(entry, &cm, &sealed, receivers, &sender_map)
                .transpose()
                .map(|result| (i, result))
        };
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

    let metadata_0 = &matched.metadata_0;
    let s = usize::from(u16::from_be_bytes(metadata_0[64..66].try_into().unwrap()));
    let len_0 = u32::from_be_bytes(metadata_0[66..70].try_into().unwrap());
    let is_final_0 = match metadata_0[70] {
        0 => false,
        1 => true,
        _ => return Err(Error::InvalidMessage),
    };
    let p_0 = u64::from_be_bytes(metadata_0[71..79].try_into().unwrap());
    let h_0: [u8; 64] = metadata_0[79..143].try_into().unwrap();

    let h = header_len(s).map_err(|_| Error::InvalidMessage)?;
    if index >= s {
        return Err(Error::InvalidMessage);
    }
    if is_final_0 {
        if len_0 as usize > CHUNK_SIZE {
            return Err(Error::InvalidMessage);
        }
        let m = h + u64::from(len_0);
        if p_0 > MAX_MESSAGE_LEN - m {
            return Err(Error::InvalidMessage);
        }
        if len_0 == 0 && h_0 != chunks::empty_chunk_hash() {
            return Err(Error::InvalidMessage);
        }
    } else if len_0 as usize != CHUNK_SIZE || p_0 != 0 {
        return Err(Error::InvalidMessage);
    }

    // Finish hashing H_R over exact msg[PREFIX..h], retaining any lookahead bytes past h.
    let remaining = (s - count) * RECIPIENT_ENTRY_SIZE;
    let used = remaining.min(batch.len());
    if used < batch.len() {
        region.update(&batch[..used]);
    } else {
        region = updated;
        region.update(batch.as_chunks::<RECIPIENT_ENTRY_SIZE>().1);
    }
    let retained = batch[used..].to_vec();
    let mut missing = remaining - used;
    while missing != 0 {
        let n = missing.min(batch.len());
        read_at_least(input, &mut batch[..n], n)?;
        region.update(&batch[..n]);
        missing -= n;
    }

    let d_0 = header_digest(&cm, &region.finalize(), metadata_0);
    matched
        .identities
        .sender
        .vk()
        .verify(&d_0, HEADER_SIG_CTX, &matched.signature_0)
        .map_err(|_| Error::InvalidMessage)?;

    Ok(Opened {
        identities: matched.identities,
        cm,
        dem: matched.dem,
        #[cfg(test)]
        padded_recipient_count: s,
        header_len: h,
        len_0,
        is_final_0,
        p_0,
        h_0,
        retained,
    })
}

#[cfg(test)]
mod tests;
