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
    mldsa87::{PreparedVerifyingKey87, SigningKey87, VerifyingKey87},
    mlkem1024::{DecapsulationKey1024, EncapsulationKey1024},
};
use zeroize::Zeroizing;

use crate::{
    Error, Identities, Identity, MAX_RECIPIENTS, boxed, chunks,
    dem::Dem,
    io_util::{read_at_least, read_exact},
    keys::{
        MLDSA_PUBLIC_KEY_SIZE, MLDSA_SIGNATURE_SIZE, generate_ephemeral_key, hkdf_expand,
        hkdf_extract, pkh_mldsa, pkh_mldsa_bytes, sign_bytes, verify_bytes,
    },
    layout::{PREFIX, RECIPIENT_ENTRY_SIZE, header_len, padded_recipient_count},
};

mod recipients;
use recipients::Region;

const COMMITMENT_LABEL: &[u8] = b"actual-trash-v1 kdf:commitment";
const MESSAGE_LABEL: &[u8] = b"actual-trash-v1 kdf:message";
const REGION_HASH_LABEL: &[u8] = b"actual-trash-v1 hash:recipients";
const HEADER_SIG_CTX: &[u8] = b"actual-trash-v1 sig:header";
const NONCE: &[u8; 12] = &[0; 12];
pub(crate) const METADATA_SIZE: usize = MLDSA_PUBLIC_KEY_SIZE + 2 + 64 + MLDSA_PUBLIC_KEY_SIZE;
pub(crate) const MANIFEST_SIZE: usize = METADATA_SIZE + MLDSA_SIGNATURE_SIZE + AesGcm::TAG_SIZE;
pub(crate) const HEADER_SIGN_MSG_SIZE: usize = 64 + 64 + 2 + 64 + 64;
const BATCH: usize = 128;

const _: () = assert!(METADATA_SIZE == 5_250);
const _: () = assert!(MANIFEST_SIZE == 9_893);
const _: () = assert!(64 + MANIFEST_SIZE == PREFIX);
const _: () = assert!(HEADER_SIGN_MSG_SIZE == 258);
const _: () = assert!(MAX_RECIPIENTS <= u16::MAX as usize);

struct MessageKeys {
    cm: [u8; 64],
    stream: Zeroizing<[u8; 32]>,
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

    fn derive(z: &[u8; 64], sender_id: &Identity) -> Self {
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

pub(super) fn region_hasher() -> Sha512 {
    let mut h = Sha512::default();
    h.update(REGION_HASH_LABEL);
    h
}

pub(crate) fn header_sign_message(
    cm: &[u8; 64],
    id_s: &[u8; 64],
    s: u16,
    h_r: &[u8; 64],
    ephem_id: &[u8; 64],
) -> [u8; HEADER_SIGN_MSG_SIZE] {
    let mut msg = [0u8; HEADER_SIGN_MSG_SIZE];
    msg[..64].copy_from_slice(cm);
    msg[64..128].copy_from_slice(id_s);
    msg[128..130].copy_from_slice(&s.to_be_bytes());
    msg[130..194].copy_from_slice(h_r);
    msg[194..258].copy_from_slice(ephem_id);
    msg
}

struct ManifestMetaFields<'a> {
    vk_s_bytes: &'a [u8; MLDSA_PUBLIC_KEY_SIZE],
    padded_recipient_count: u16,
    h_r: &'a [u8; 64],
    ephem_vk_bytes: &'a [u8; MLDSA_PUBLIC_KEY_SIZE],
}

fn parse_manifest_meta(bytes: &[u8; METADATA_SIZE]) -> ManifestMetaFields<'_> {
    let vk_s_bytes = bytes[..MLDSA_PUBLIC_KEY_SIZE].try_into().unwrap();
    let s_off = MLDSA_PUBLIC_KEY_SIZE;
    let padded_recipient_count = u16::from_be_bytes(bytes[s_off..s_off + 2].try_into().unwrap());
    let h_r_off = s_off + 2;
    let h_r = bytes[h_r_off..h_r_off + 64].try_into().unwrap();
    let ephem_off = h_r_off + 64;
    let ephem_vk_bytes = bytes[ephem_off..].try_into().unwrap();
    ManifestMetaFields {
        vk_s_bytes,
        padded_recipient_count,
        h_r,
        ephem_vk_bytes,
    }
}

fn seal_manifest(
    keys: &MessageKeys,
    vk_s: &VerifyingKey87,
    padded_recipient_count: u16,
    h_r: &[u8; 64],
    ephem_vk: &VerifyingKey87,
    header_sig: &[u8; MLDSA_SIGNATURE_SIZE],
) -> Box<[u8; MANIFEST_SIZE]> {
    let mut bytes = boxed::zeroed::<MANIFEST_SIZE>();
    let mut off = 0;
    bytes[off..off + MLDSA_PUBLIC_KEY_SIZE].copy_from_slice(vk_s.as_bytes());
    off += MLDSA_PUBLIC_KEY_SIZE;
    bytes[off..off + 2].copy_from_slice(&padded_recipient_count.to_be_bytes());
    off += 2;
    bytes[off..off + 64].copy_from_slice(h_r);
    off += 64;
    bytes[off..off + MLDSA_PUBLIC_KEY_SIZE].copy_from_slice(ephem_vk.as_bytes());
    off += MLDSA_PUBLIC_KEY_SIZE;
    debug_assert_eq!(off, METADATA_SIZE);
    bytes[off..off + MLDSA_SIGNATURE_SIZE].copy_from_slice(header_sig);
    seal_gcm(&keys.manifest, &keys.cm, &mut *bytes);
    bytes
}

/// Sign and encrypt an entire message in a single pipe-to-pipe pass (§6.1).
pub(crate) fn encrypt_stream(
    sender: &SigningKey87,
    recipients: &[(Identity, &EncapsulationKey1024)],
    body: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let padded_recipient_count = padded_recipient_count(recipients.len())?;
    let h = header_len(padded_recipient_count)?;
    let assignment = recipients::assign(recipients, padded_recipient_count)?;
    let mut z = Zeroizing::new([0; 64]);
    getrandom::fill(&mut *z).map_err(|_| Error::Randomness)?;
    let sender_vk = sender.verifying_key();
    let sender_id = Identity::from_verifying_key(sender_vk);
    let keys = MessageKeys::derive(&z, &sender_id);
    let (region, region_digest) = Region::build(&assignment, &keys.cm, &z)?;
    let dem = Dem::new(&keys.stream);

    let ephem = generate_ephemeral_key()?;
    let ephem_vk = ephem.signing_key().verifying_key();
    let ephem_id = pkh_mldsa(ephem_vk);
    let s_u16 = padded_recipient_count as u16;
    let sig_msg = header_sign_message(
        &keys.cm,
        sender_id.as_bytes(),
        s_u16,
        &region_digest,
        &ephem_id,
    );
    let header_sig = sign_bytes(sender, &sig_msg, HEADER_SIG_CTX)?;
    let manifest = seal_manifest(
        &keys,
        sender_vk,
        s_u16,
        &region_digest,
        ephem_vk,
        &header_sig,
    );

    output.write_all(&keys.cm)?;
    output.write_all(&*manifest)?;
    region.write_to(&mut output)?;

    chunks::encrypt_body(&keys.cm, &dem, h, &ephem, body, output)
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
    pub(crate) ephem_vk: Box<PreparedVerifyingKey87>,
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

    let meta = parse_manifest_meta(matched.manifest_meta());
    let s = usize::from(meta.padded_recipient_count);

    if !senders
        .iter()
        .any(|sender| sender.borrow() == &matched.sender_id)
        || index >= s
        || s > max_candidates
    {
        return Err(Error::InvalidMessage);
    }
    let h = header_len(s).map_err(|_| Error::InvalidMessage)?;

    // Verify σ_hdr before reading the remaining bytes of R so a forged signature
    // rejects immediately without reading up to h (§6.2).
    let sender_vk = VerifyingKey87::from_bytes(meta.vk_s_bytes);
    let ephem_id = pkh_mldsa_bytes(meta.ephem_vk_bytes);
    let sig_msg = header_sign_message(
        &cm,
        matched.sender_id.as_bytes(),
        meta.padded_recipient_count,
        meta.h_r,
        &ephem_id,
    );
    verify_bytes(&sender_vk, &sig_msg, HEADER_SIG_CTX, matched.header_sig())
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

    if &region.finalize() != meta.h_r {
        return Err(Error::InvalidMessage);
    }

    let ephem_vk = Box::new(VerifyingKey87::from_bytes(meta.ephem_vk_bytes).prepare());

    Ok(Opened {
        identities: Identities {
            sender: sender_vk,
            recipient: matched.recipient,
        },
        cm,
        dem: matched.dem,
        #[cfg(test)]
        padded_recipient_count: s,
        header_len: h,
        ephem_vk,
        retained,
    })
}

#[cfg(test)]
mod tests;
