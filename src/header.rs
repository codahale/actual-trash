//! Message header, manifest, and ordered recipient search (§§5.2, 5.4, 6).
use std::{
    borrow::Borrow,
    io::{Read, Write},
};

use rayon::prelude::*;
use verified_garbage::{
    aead::aes_gcm::AesGcm,
    hashes::sha512::Sha512,
    kdf::hkdf::Hkdf,
    mlkem1024::{DecapsulationKey1024, EncapsulationKey1024},
    slhdsa_shake_256s::{SigningKey256s, VerifyingKey256s},
};
use zeroize::Zeroizing;

use crate::{
    Error, Identities, MAX_RECIPIENTS, boxed, chunks,
    dem::Dem,
    hypertree::{HypertreeSigner, WOTS_N},
    io_util::{read_at_least, read_exact},
    keys::{SLH_SIGNATURE_SIZE, hkdf_expand, hkdf_extract, sign_bytes, verify_bytes},
    layout::{PREFIX, RECIPIENT_ENTRY_SIZE, header_len, padded_recipient_count},
};

mod recipients;
use recipients::Region;

const COMMITMENT_LABEL: &[u8] = b"actual-trash-v1 kdf:commitment";
const MESSAGE_LABEL: &[u8] = b"actual-trash-v1 kdf:message";
const REGION_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:recipients";
const HEADER_SIG_CTX: &[u8] = b"actual-trash-v1 sig:header";
const NONCE: &[u8; 12] = &[0; 12];
pub(crate) const METADATA_SIZE: usize = 64 + 2 + 64 + 32 + 32;
pub(crate) const MANIFEST_SIZE: usize = METADATA_SIZE + SLH_SIGNATURE_SIZE + AesGcm::TAG_SIZE;
const BATCH: usize = 128;

const _: () = assert!(METADATA_SIZE == 194);
const _: () = assert!(MANIFEST_SIZE == 30_002);
const _: () = assert!(64 + MANIFEST_SIZE == PREFIX);
const _: () = assert!(MAX_RECIPIENTS <= u16::MAX as usize);

struct MessageKeys {
    cm: [u8; 64],
    stream: Zeroizing<[u8; 32]>,
    manifest: Zeroizing<[u8; 32]>,
}

impl MessageKeys {
    fn derive_cm_from(hkdf: &Hkdf<Sha512>, vk_s: &VerifyingKey256s) -> [u8; 64] {
        let mut info = [0; COMMITMENT_LABEL.len() + 64];
        info[..COMMITMENT_LABEL.len()].copy_from_slice(COMMITMENT_LABEL);
        info[COMMITMENT_LABEL.len()..].copy_from_slice(vk_s.as_bytes());
        *hkdf_expand::<64>(hkdf, &info)
    }

    fn derive_keys_from(hkdf: &Hkdf<Sha512>) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        let material = hkdf_expand::<64>(hkdf, MESSAGE_LABEL);
        (
            Zeroizing::new(material[..32].try_into().unwrap()),
            Zeroizing::new(material[32..].try_into().unwrap()),
        )
    }

    fn derive(z: &[u8; 64], sender: &VerifyingKey256s) -> Self {
        let hkdf = hkdf_extract(z);
        let cm = Self::derive_cm_from(&hkdf, sender);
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

pub(super) fn region_hasher() -> Sha512 {
    let mut h = Sha512::default();
    h.update(REGION_HASH_LABEL);
    h
}

fn header_sign_message(
    cm: &[u8; 64],
    manifest_meta: &[u8; METADATA_SIZE],
) -> [u8; 64 + METADATA_SIZE] {
    let mut msg = [0u8; 64 + METADATA_SIZE];
    msg[..64].copy_from_slice(cm);
    msg[64..].copy_from_slice(manifest_meta);
    msg
}

struct ManifestMetadata {
    vk_s: VerifyingKey256s,
    padded_recipient_count: u16,
    h_r: [u8; 64],
    ht_root: [u8; WOTS_N],
    trailer_pk: [u8; WOTS_N],
}

impl ManifestMetadata {
    fn encode(&self) -> [u8; METADATA_SIZE] {
        let mut bytes = [0; METADATA_SIZE];
        bytes[..64].copy_from_slice(self.vk_s.as_bytes());
        bytes[64..66].copy_from_slice(&self.padded_recipient_count.to_be_bytes());
        bytes[66..130].copy_from_slice(&self.h_r);
        bytes[130..162].copy_from_slice(&self.ht_root);
        bytes[162..194].copy_from_slice(&self.trailer_pk);
        bytes
    }

    fn decode(bytes: &[u8; METADATA_SIZE]) -> Self {
        Self {
            vk_s: VerifyingKey256s::from_bytes(bytes[..64].try_into().unwrap()),
            padded_recipient_count: u16::from_be_bytes(bytes[64..66].try_into().unwrap()),
            h_r: bytes[66..130].try_into().unwrap(),
            ht_root: bytes[130..162].try_into().unwrap(),
            trailer_pk: bytes[162..194].try_into().unwrap(),
        }
    }
}

fn seal_manifest(
    keys: &MessageKeys,
    manifest_meta: &[u8; METADATA_SIZE],
    header_sig: &[u8; SLH_SIGNATURE_SIZE],
) -> Box<[u8; MANIFEST_SIZE]> {
    let mut bytes = boxed::zeroed::<MANIFEST_SIZE>();
    bytes[..METADATA_SIZE].copy_from_slice(manifest_meta);
    bytes[METADATA_SIZE..METADATA_SIZE + SLH_SIGNATURE_SIZE].copy_from_slice(header_sig);
    seal_gcm(&keys.manifest, &keys.cm, &mut *bytes);
    bytes
}

/// Sign and encrypt an entire message in a single pipe-to-pipe pass (§6.1).
pub(crate) fn encrypt_stream(
    sender: &SigningKey256s,
    recipients: &[(&VerifyingKey256s, &EncapsulationKey1024)],
    body: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let padded_recipient_count = padded_recipient_count(recipients.len())?;
    let h = header_len(padded_recipient_count)?;
    let assignment = recipients::assign(recipients, padded_recipient_count)?;
    let mut z = Zeroizing::new([0; 64]);
    getrandom::fill(&mut *z).map_err(|_| Error::Randomness)?;
    let keys = MessageKeys::derive(&z, sender.verifying_key());
    let (region, region_digest) = Region::build(&assignment, &keys.cm, &z)?;
    let dem = Dem::new(&keys.stream);

    let (ht, ht_root, trailer_pk) = HypertreeSigner::generate(&keys.cm)?;
    let manifest_meta = ManifestMetadata {
        vk_s: sender.verifying_key().clone(),
        padded_recipient_count: padded_recipient_count as u16,
        h_r: region_digest,
        ht_root,
        trailer_pk,
    }
    .encode();
    let sig_msg = header_sign_message(&keys.cm, &manifest_meta);
    let header_sig = sign_bytes(sender, &sig_msg, HEADER_SIG_CTX)?;
    let manifest = seal_manifest(&keys, &manifest_meta, &header_sig);

    output.write_all(&keys.cm)?;
    output.write_all(&*manifest)?;
    region.write_to(&mut output)?;

    chunks::encrypt_body(&keys.cm, &dem, h, ht, body, output)
}

/// Verified header state returned only after `σ_hdr` and `H_R` pass (§6.2).
/// Pass `opened.retained` to `FrameReader::with_retained` for sequential reads.
pub(crate) struct Opened {
    pub(crate) identities: Identities,
    pub(crate) cm: [u8; 64],
    pub(crate) dem: Dem,
    #[cfg(test)]
    pub(crate) padded_recipient_count: usize,
    pub(crate) header_len: u64,
    pub(crate) ht_root: [u8; WOTS_N],
    pub(crate) trailer_pk: [u8; WOTS_N],
    pub(crate) retained: Vec<u8>,
}

pub(crate) fn read<S: Borrow<VerifyingKey256s>>(
    input: &mut impl Read,
    receivers: &[(&VerifyingKey256s, &DecapsulationKey1024)],
    senders: &[S],
) -> Result<Opened, Error> {
    read_capped(input, receivers, senders, MAX_RECIPIENTS)
}

pub(crate) fn read_capped<S: Borrow<VerifyingKey256s>>(
    input: &mut impl Read,
    receivers: &[(&VerifyingKey256s, &DecapsulationKey1024)],
    senders: &[S],
    max_candidates: usize,
) -> Result<Opened, Error> {
    let max_candidates = max_candidates.min(MAX_RECIPIENTS);
    if receivers.is_empty() || senders.is_empty() || max_candidates == 0 {
        return Err(Error::InvalidMessage);
    }
    let receiver_entries: Vec<(&VerifyingKey256s, &DecapsulationKey1024, [u8; 64])> = receivers
        .iter()
        .map(|&(vk, dk)| (vk, dk, crate::keys::pkh_kem(dk.encapsulation_key())))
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
        if let Some((i, result)) = found {
            batch.truncate(n);
            break (count + i, result?, updated);
        }
        count += candidates.len();
        if count == max_candidates {
            return Err(Error::InvalidMessage);
        }
        region = updated;
        partial = tail.len();
        batch.copy_within(n - partial..n, 0);
        let next = (batch.len() / RECIPIENT_ENTRY_SIZE * 4).clamp(8, BATCH);
        batch.resize(next.min(max_candidates - count) * RECIPIENT_ENTRY_SIZE, 0);
    };

    let manifest_meta = &matched.manifest_meta;
    let meta = ManifestMetadata::decode(manifest_meta);
    debug_assert_eq!(meta.vk_s, matched.identities.sender);
    let s = usize::from(meta.padded_recipient_count);

    if !senders
        .iter()
        .any(|sender| sender.borrow() == &matched.identities.sender)
        || index >= s
        || s > max_candidates
    {
        return Err(Error::InvalidMessage);
    }
    let h = header_len(s).map_err(|_| Error::InvalidMessage)?;

    // Verify σ_hdr before reading the remaining bytes of R so a forged signature
    // rejects immediately without reading up to h (§6.2).
    let sig_msg = header_sign_message(&cm, manifest_meta);
    verify_bytes(
        &matched.identities.sender,
        &sig_msg,
        HEADER_SIG_CTX,
        &matched.header_sig,
    )
    .map_err(|_| Error::InvalidMessage)?;

    // Finish hashing H_R over exact msg[PREFIX..h], retaining any lookahead bytes past h.
    let remaining = (s - count) * RECIPIENT_ENTRY_SIZE;
    let used = remaining.min(batch.len());
    let candidates_bytes = batch
        .as_chunks::<RECIPIENT_ENTRY_SIZE>()
        .0
        .as_flattened()
        .len();
    if used < candidates_bytes {
        region.update(&batch[..used]);
    } else {
        region = updated;
        region.update(&batch[candidates_bytes..used]);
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

    if region.finalize() != meta.h_r {
        return Err(Error::InvalidMessage);
    }

    Ok(Opened {
        identities: matched.identities,
        cm,
        dem: matched.dem,
        #[cfg(test)]
        padded_recipient_count: s,
        header_len: h,
        ht_root: meta.ht_root,
        trailer_pk: meta.trailer_pk,
        retained,
    })
}

#[cfg(test)]
mod tests;
