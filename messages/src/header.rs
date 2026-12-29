//! Message header, compact manifest, and ordered recipient search (§§5.2, 5.4, 6).
use std::{
    borrow::Borrow,
    io::{Read, Write},
};

use rayon::prelude::*;
use subtle::ConstantTimeEq;
use verified_garbage::{
    aead::aes_gcm::AesGcm,
    hashes::sha512::Sha512,
    kdf::hkdf::Hkdf,
    mldsa87::VerifyingKey87,
    mlkem1024::{DecapsulationKey1024, EncapsulationKey1024},
};
use zeroize::Zeroizing;

use crate::{
    Error, Identities, Identity, MAX_RECIPIENTS, PinnedSigner, Signer, boxed, chunks,
    dem::Dem,
    io_util::{read_at_least, read_exact},
    keys::{MLDSA_PUBLIC_KEY_SIZE, hkdf_expand, hkdf_extract},
    layout::{PREFIX, RECIPIENT_ENTRY_SIZE, header_len, padded_recipient_count},
};

pub(crate) mod recipients;
use recipients::Region;

const COMMITMENT_LABEL: &[u8] = b"actual-trash-v1 kdf:commitment";
const MESSAGE_LABEL: &[u8] = b"actual-trash-v1 kdf:message";
const REGION_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:recipients";
const NONCE: &[u8; 12] = &[0; 12];
pub(crate) const METADATA_SIZE: usize = MLDSA_PUBLIC_KEY_SIZE + 2 + 64;
pub(crate) const MANIFEST_SIZE: usize = METADATA_SIZE + AesGcm::TAG_SIZE;
const BATCH: usize = 128;

const _: () = assert!(METADATA_SIZE == 2_658);
const _: () = assert!(MANIFEST_SIZE == 2_674);
const _: () = assert!(64 + MANIFEST_SIZE == PREFIX);
const _: () = assert!(MAX_RECIPIENTS <= u16::MAX as usize);

pub(crate) struct MessageKeys {
    pub(crate) cm: [u8; 64],
    pub(crate) stream: Zeroizing<[u8; 32]>,
    manifest: Zeroizing<[u8; 32]>,
}

impl MessageKeys {
    fn derive_cm_from(hkdf: &Hkdf<Sha512>, id_s: &Identity) -> [u8; 64] {
        let mut info = [0; COMMITMENT_LABEL.len() + 64];
        info[..COMMITMENT_LABEL.len()].copy_from_slice(COMMITMENT_LABEL);
        info[COMMITMENT_LABEL.len()..].copy_from_slice(id_s.as_bytes());
        *hkdf_expand::<64>(hkdf, &info)
    }

    fn derive_keys_from(hkdf: &Hkdf<Sha512>) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        let material = hkdf_expand::<64>(hkdf, MESSAGE_LABEL);
        (
            Zeroizing::new(material[..32].try_into().unwrap()),
            Zeroizing::new(material[32..].try_into().unwrap()),
        )
    }

    pub(crate) fn derive(z: &[u8; 64], sender_id: &Identity) -> Self {
        let hkdf = hkdf_extract(z);
        let cm = Self::derive_cm_from(&hkdf, sender_id);
        let (stream, manifest) = Self::derive_keys_from(&hkdf);
        Self {
            cm,
            stream,
            manifest,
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

pub(crate) fn region_hasher() -> Sha512 {
    let mut h = Sha512::default();
    h.update(REGION_HASH_LABEL);
    h
}

struct ManifestMetaFields<'a> {
    vk_s_bytes: &'a [u8; MLDSA_PUBLIC_KEY_SIZE],
    padded_recipient_count: u16,
    h_r: &'a [u8; 64],
}

fn parse_manifest_meta(bytes: &[u8; METADATA_SIZE]) -> ManifestMetaFields<'_> {
    let vk_s_bytes = bytes[..MLDSA_PUBLIC_KEY_SIZE].try_into().unwrap();
    let s_off = MLDSA_PUBLIC_KEY_SIZE;
    let padded_recipient_count = u16::from_be_bytes(bytes[s_off..s_off + 2].try_into().unwrap());
    let h_r_off = s_off + 2;
    let h_r = bytes[h_r_off..].try_into().unwrap();
    ManifestMetaFields {
        vk_s_bytes,
        padded_recipient_count,
        h_r,
    }
}

pub(crate) fn seal_manifest(
    keys: &MessageKeys,
    vk_s: &VerifyingKey87,
    padded_recipient_count: u16,
    h_r: &[u8; 64],
) -> Box<[u8; MANIFEST_SIZE]> {
    let mut bytes = boxed::zeroed::<MANIFEST_SIZE>();
    let mut off = 0;
    bytes[off..off + MLDSA_PUBLIC_KEY_SIZE].copy_from_slice(vk_s.as_bytes());
    off += MLDSA_PUBLIC_KEY_SIZE;
    bytes[off..off + 2].copy_from_slice(&padded_recipient_count.to_be_bytes());
    off += 2;
    bytes[off..off + 64].copy_from_slice(h_r);
    off += 64;
    debug_assert_eq!(off, METADATA_SIZE);
    seal_gcm(&keys.manifest, &keys.cm, &mut *bytes);
    bytes
}

/// Sign and encrypt an entire message in a single pipe-to-pipe pass (§6.1).
pub(crate) fn encrypt_stream(
    sender: &dyn Signer,
    recipients: &[(Identity, &EncapsulationKey1024)],
    body: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let padded_recipient_count = padded_recipient_count(recipients.len())?;
    let sender = PinnedSigner::new(sender);
    let h = header_len(padded_recipient_count)?;
    let s_u16 = padded_recipient_count as u16;
    // Release the recipient region and temporary keys before allocating chunk buffers.
    let (cm, dem, region_digest) = {
        let assignment = recipients::assign(recipients, padded_recipient_count)?;
        let mut z = Zeroizing::new([0; 64]);
        getrandom::fill(&mut *z).map_err(|_| Error::Randomness)?;
        let sender_vk = sender.verifying_key();
        let sender_id = Identity::from_verifying_key(sender_vk);
        let keys = MessageKeys::derive(&z, &sender_id);
        let (region, region_digest) = Region::build(&assignment, &keys.cm, &z)?;
        let manifest = seal_manifest(&keys, sender_vk, s_u16, &region_digest);

        output.write_all(&keys.cm)?;
        output.write_all(&*manifest)?;
        region.write_to(&mut output)?;
        (keys.cm, Dem::new(&keys.stream), region_digest)
    };

    chunks::encrypt_body(
        &sender,
        &chunks::BodyContext {
            cm: &cm,
            dem: &dem,
            padded_recipient_count: s_u16,
            region_digest: &region_digest,
            header_len: h,
        },
        body,
        output,
    )
}

/// Header state returned after recipient search and `H_R` check (§6.2).
/// Sender authenticity is established only when `σ_end` verifies at EOF.
/// Sequential reads must replay `retained` before resuming the input stream.
pub(crate) struct Opened {
    pub(crate) identities: Identities,
    pub(crate) cm: [u8; 64],
    pub(crate) padded_recipient_count: u16,
    pub(crate) region_digest: [u8; 64],
    pub(crate) dem: Dem,
    pub(crate) header_len: u64,
    pub(crate) retained: Vec<u8>,
}

pub(crate) fn read<S: Borrow<Identity>>(
    input: &mut impl Read,
    receivers: &[(Identity, &DecapsulationKey1024)],
    senders: &[S],
) -> Result<Opened, Error> {
    read_capped(input, receivers, senders, MAX_RECIPIENTS)
}

pub(crate) fn read_capped<S: Borrow<Identity>>(
    input: &mut impl Read,
    receivers: &[(Identity, &DecapsulationKey1024)],
    senders: &[S],
    max_candidates: usize,
) -> Result<Opened, Error> {
    let max_candidates = max_candidates.min(MAX_RECIPIENTS);
    if receivers.is_empty() || senders.is_empty() || max_candidates == 0 {
        return Err(Error::InvalidMessage);
    }
    let receiver_entries: Vec<(Identity, &DecapsulationKey1024, [u8; 64])> = receivers
        .iter()
        .map(|&(id, dk)| (id, dk, crate::keys::pkh_kem(dk.encapsulation_key())))
        .collect();

    let mut cm = [0; 64];
    let mut sealed = boxed::zeroed::<MANIFEST_SIZE>();
    read_exact(input, &mut cm)?;
    read_exact(input, &mut *sealed)?;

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
        // `find_map_first` always returns the lowest-index match in wire order,
        // so an earlier candidate with `i < s` always beats a lookahead match at
        // `i >= s`, and a match at `i >= s` can reject immediately below without
        // scanning further.
        let check = |(i, entry): (usize, &[u8; RECIPIENT_ENTRY_SIZE])| {
            recipients::find(entry, &cm, &sealed, &receiver_entries)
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
        partial = tail.len();
        if let Some((i, result)) = found {
            batch.truncate(n);
            break (count + i, result?, updated);
        }
        count += candidates.len();
        if count == max_candidates {
            return Err(Error::InvalidMessage);
        }
        region = updated;
        batch.copy_within(n - partial..n, 0);
        let next = (batch.len() / RECIPIENT_ENTRY_SIZE * 4).clamp(8, BATCH);
        batch.resize(next.min(max_candidates - count) * RECIPIENT_ENTRY_SIZE, 0);
    };

    let meta = parse_manifest_meta(matched.manifest_meta());
    let padded_recipient_count = meta.padded_recipient_count;
    let s = usize::from(padded_recipient_count);

    if !senders
        .iter()
        .any(|sender| sender.borrow() == &matched.sender_id)
        || index >= s
        || s > max_candidates
    {
        return Err(Error::InvalidMessage);
    }
    let h = header_len(s).map_err(|_| Error::InvalidMessage)?;
    let sender_vk = VerifyingKey87::from_bytes(meta.vk_s_bytes);
    let claimed_region_digest = *meta.h_r;

    // Finish hashing H_R over exact msg[PREFIX..h], retaining any lookahead bytes past h.
    let remaining = (s - count) * RECIPIENT_ENTRY_SIZE;
    let used = remaining.min(batch.len());
    // The speculative hash covers complete entries only, excluding the partial tail.
    let hashed = batch.len() - partial;
    if hashed > used {
        region.update(&batch[..used]);
    } else {
        region = updated;
        region.update(&batch[hashed..used]);
    }
    let retained = batch[used..].to_vec();
    let mut missing = remaining - used;
    if missing > batch.len() {
        batch.resize(missing.min(64 * 1024), 0);
    }
    while missing != 0 {
        let n = missing.min(batch.len());
        read_exact(input, &mut batch[..n])?;
        region.update(&batch[..n]);
        missing -= n;
    }

    if !bool::from(region.finalize().ct_eq(&claimed_region_digest)) {
        return Err(Error::InvalidMessage);
    }

    Ok(Opened {
        identities: Identities {
            sender: sender_vk,
            recipient: matched.recipient,
        },
        cm,
        padded_recipient_count,
        region_digest: claimed_region_digest,
        dem: matched.dem,
        header_len: h,
        retained,
    })
}

#[cfg(test)]
mod tests;
