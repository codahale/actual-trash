//! Recipient placement, wrapping, and ordered discovery (§§5.2, 6.2).
use std::{collections::HashSet, io::Write};

use rayon::prelude::*;
use subtle::ConstantTimeEq;
use verified_garbage::{
    cipher::aes::AesCtr, error::MlKemError, hashes::sha512::Sha512, kdf::hkdf::Hkdf,
    mlkem1024::DecapsulationKey1024,
};
use zeroize::Zeroizing;

use super::{MANIFEST_SIZE, METADATA_SIZE, MessageKeys, open_gcm, region_hasher, seal_gcm};
use crate::{
    Error, Identities, Identity, Recipient,
    boxed::ZeroizingBox,
    dem::Dem,
    kemeleon::{self, ENCODED_SIZE},
    keys::{SLH_SIGNATURE_SIZE, hkdf_expand},
    layout::RECIPIENT_ENTRY_SIZE,
};

const RECIPIENT_LABEL: &[u8] = b"actual-trash-v1 kdf:recipient";
const WRAPPED_SIZE: usize = 64 + 16;

pub(super) struct Matched {
    pub(super) identities: Identities,
    pub(super) dem: Dem,
    pub(super) metadata_0: [u8; METADATA_SIZE],
    pub(super) signature_0: ZeroizingBox<SLH_SIGNATURE_SIZE>,
}

/// Compact recipient region storing only real entries and an ephemeral CSPRNG
/// seed for regenerating dummy entries on the fly (`O(r)` memory, §§5.2, 6.1).
pub(crate) struct Region {
    padded_count: usize,
    real: Vec<(usize, [u8; RECIPIENT_ENTRY_SIZE])>,
    dummy_seed: Zeroizing<[u8; 32]>,
}

fn fill_dummy(seed: &[u8; 32], slot: usize, out: &mut [u8; RECIPIENT_ENTRY_SIZE]) {
    let mut iv = [0u8; 16];
    iv[..8].copy_from_slice(&(slot as u64).to_be_bytes());
    out.fill(0);
    AesCtr::new(seed, &iv).unwrap().apply_keystream_final(out);
}

impl Region {
    pub(super) fn build(
        assignment: &[Option<&Recipient>],
        cm: &[u8; 64],
        z: &[u8; 64],
    ) -> Result<(Self, [u8; 64]), Error> {
        let real_slots: Vec<(usize, &Recipient)> = assignment
            .iter()
            .enumerate()
            .filter_map(|(i, r)| r.map(|rec| (i, rec)))
            .collect();
        let mut real = vec![(0usize, [0u8; RECIPIENT_ENTRY_SIZE]); real_slots.len()];
        if real_slots.len() >= 4 && rayon::current_num_threads() > 1 {
            real.par_iter_mut().zip(&real_slots).try_for_each(
                |((slot_out, entry_out), &(slot, recipient))| {
                    *slot_out = slot;
                    generate_real_into(recipient, cm, z, entry_out)
                },
            )?;
        } else {
            for ((slot_out, entry_out), &(slot, recipient)) in real.iter_mut().zip(&real_slots) {
                *slot_out = slot;
                generate_real_into(recipient, cm, z, entry_out)?;
            }
        }

        let mut dummy_seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *dummy_seed).map_err(|_| Error::Randomness)?;

        let region = Self {
            padded_count: assignment.len(),
            real,
            dummy_seed,
        };
        let mut hasher = region_hasher();
        let mut dummy = [0u8; RECIPIENT_ENTRY_SIZE];
        let mut next_real = 0;
        for slot in 0..region.padded_count {
            if let Some((idx, entry)) = region.real.get(next_real)
                && *idx == slot
            {
                hasher.update(entry);
                next_real += 1;
            } else {
                fill_dummy(&region.dummy_seed, slot, &mut dummy);
                hasher.update(&dummy);
            }
        }
        Ok((region, hasher.finalize()))
    }

    pub(crate) fn write_to(&self, output: &mut (impl Write + ?Sized)) -> Result<(), Error> {
        let mut dummy = [0u8; RECIPIENT_ENTRY_SIZE];
        let mut next_real = 0;
        for slot in 0..self.padded_count {
            if let Some((idx, entry)) = self.real.get(next_real)
                && *idx == slot
            {
                output.write_all(entry)?;
                next_real += 1;
            } else {
                fill_dummy(&self.dummy_seed, slot, &mut dummy);
                output.write_all(&dummy)?;
            }
        }
        Ok(())
    }
}

pub(super) fn assign(
    recipients: &[Recipient],
    padded_recipient_count: usize,
) -> Result<Vec<Option<&Recipient>>, Error> {
    if recipients.is_empty() || recipients.len() > padded_recipient_count {
        return Err(Error::InvalidRecipients);
    }
    let mut recipient_entries = Vec::with_capacity(padded_recipient_count);
    recipient_entries.extend(recipients.iter().map(Some));
    // Reject duplicate encapsulation keys ek_R; the same identity vk_R may
    // appear in multiple targets with distinct encapsulation keys (§§2.1, 6.1).
    recipient_entries.sort_unstable_by_key(|recipient| recipient.map(|r| r.ek().as_bytes()));
    if recipient_entries
        .windows(2)
        .any(|pair| pair[0].map(|r| r.ek().as_bytes()) == pair[1].map(|r| r.ek().as_bytes()))
    {
        return Err(Error::InvalidRecipients);
    }
    recipient_entries.resize(padded_recipient_count, None);
    const { assert!(crate::MAX_RECIPIENTS <= 1 << 16) };
    let mut rng = Zeroizing::new([0u8; 256]);
    let mut pos = rng.len();
    for n in (2..=padded_recipient_count).rev() {
        let mask = n.next_power_of_two() - 1;
        loop {
            if pos == rng.len() {
                getrandom::fill(&mut *rng).map_err(|_| Error::Randomness)?;
                pos = 0;
            }
            let draw = u16::from_le_bytes([rng[pos], rng[pos + 1]]);
            pos += 2;
            let i = usize::from(draw) & mask;
            if i < n {
                recipient_entries.swap(i, n - 1);
                break;
            }
        }
    }
    Ok(recipient_entries)
}

fn recipient_info(
    cm: &[u8; 64],
    recipient: &Recipient,
) -> [u8; RECIPIENT_LABEL.len() + 64 + 64 + 64] {
    let mut info = [0; RECIPIENT_LABEL.len() + 64 + 64 + 64];
    let a = RECIPIENT_LABEL.len();
    info[..a].copy_from_slice(RECIPIENT_LABEL);
    info[a..a + 64].copy_from_slice(cm);
    info[a + 64..a + 128].copy_from_slice(recipient.identity().as_bytes());
    info[a + 128..].copy_from_slice(recipient.kem_key_hash());
    info
}

fn derive(ss: &[u8; 32], cm: &[u8; 64], recipient: &Recipient) -> Zeroizing<[u8; 96]> {
    hkdf_expand(&Hkdf::new(None, ss), &recipient_info(cm, recipient))
}

fn aad(cm: &[u8; 64], rcm: &[u8]) -> [u8; 128] {
    let mut bytes = [0; 128];
    bytes[..64].copy_from_slice(cm);
    bytes[64..].copy_from_slice(rcm);
    bytes
}

#[cfg(test)]
pub(super) fn generate_real(
    recipient: &Recipient,
    cm: &[u8; 64],
    z: &[u8; 64],
) -> Result<[u8; RECIPIENT_ENTRY_SIZE], Error> {
    let mut entry = [0; RECIPIENT_ENTRY_SIZE];
    generate_real_into(recipient, cm, z, &mut entry)?;
    Ok(entry)
}

fn generate_real_into(
    recipient: &Recipient,
    cm: &[u8; 64],
    z: &[u8; 64],
    out: &mut [u8; RECIPIENT_ENTRY_SIZE],
) -> Result<(), Error> {
    let (ss, ct) = recipient.ek().encapsulate().map_err(|e| match e {
        MlKemError::Randomness => Error::Randomness,
        _ => Error::Cryptography,
    })?;
    let keys = derive(&Zeroizing::new(ss), cm, recipient);
    let encoded = kemeleon::encode(&ct)?;
    wrap_into(&encoded, &keys, cm, z, out);
    Ok(())
}

fn wrap_into(
    encoded: &[u8; ENCODED_SIZE],
    keys: &[u8; 96],
    cm: &[u8; 64],
    z: &[u8; 64],
    entry: &mut [u8; RECIPIENT_ENTRY_SIZE],
) {
    let (rcm, key) = keys.split_at(64);
    let (ec, rest) = entry.split_at_mut(ENCODED_SIZE);
    let (commitment, wrapped) = rest.split_at_mut(64);
    ec.copy_from_slice(encoded);
    commitment.copy_from_slice(rcm);
    wrapped[..64].copy_from_slice(z);
    seal_gcm(key.try_into().unwrap(), &aad(cm, rcm), wrapped);
}

#[cfg(test)]
fn wrap(
    encoded: &[u8; ENCODED_SIZE],
    keys: &[u8; 96],
    cm: &[u8; 64],
    z: &[u8; 64],
) -> [u8; RECIPIENT_ENTRY_SIZE] {
    let mut entry = [0; RECIPIENT_ENTRY_SIZE];
    wrap_into(encoded, keys, cm, z, &mut entry);
    entry
}

pub(super) fn find(
    entry: &[u8; RECIPIENT_ENTRY_SIZE],
    cm: &[u8; 64],
    manifest_sealed: &[u8; MANIFEST_SIZE],
    receivers: &[(&DecapsulationKey1024, &Recipient)],
    senders: &HashSet<Identity>,
) -> Result<Option<Box<Matched>>, Error> {
    let (encoded, rest) = entry.split_first_chunk::<ENCODED_SIZE>().unwrap();
    let (rcm, wrapped) = rest.split_at(64);
    let ct = kemeleon::decode(encoded);
    for &(dk, recipient) in receivers {
        let ss = Zeroizing::new(dk.decapsulate(&ct).map_err(|_| Error::InvalidMessage)?);
        let info = recipient_info(cm, recipient);
        let hkdf = Hkdf::<Sha512>::new(None, &*ss);
        // Check the first 64-byte HKDF block (rcm_i) before expanding the wrap key block.
        let expected = hkdf_expand::<64>(&hkdf, &info);
        if !bool::from(expected.ct_eq(rcm)) {
            continue;
        }
        let keys = hkdf_expand::<96>(&hkdf, &info);
        let wrap_key: &[u8; 32] = keys[64..].try_into().unwrap();
        let mut copy = Zeroizing::new(<[u8; WRAPPED_SIZE]>::try_from(wrapped).unwrap());
        let Ok(z_slice) = open_gcm(wrap_key, &aad(cm, rcm), &mut *copy) else {
            continue;
        };
        let z: &[u8; 64] = z_slice.try_into().unwrap();
        let z_hkdf = Hkdf::<Sha512>::new(None, z);
        let (stream_key, manifest_key) = MessageKeys::derive_keys_from(&z_hkdf);
        let mut manifest_buf = Zeroizing::new(manifest_sealed.to_vec());
        let Ok(plain) = open_gcm(&manifest_key, cm, &mut manifest_buf) else {
            continue;
        };
        let (metadata_0, sig_slice) = plain.split_first_chunk::<METADATA_SIZE>().unwrap();
        let vk_s = Identity::from_bytes(metadata_0[..64].try_into().unwrap());
        let cm_check = MessageKeys::derive_cm_from(&z_hkdf, vk_s);
        if !bool::from(cm_check.ct_eq(cm)) {
            continue;
        }
        if senders.contains(&vk_s) {
            return Ok(Some(Box::new(Matched {
                identities: Identities {
                    sender: vk_s,
                    recipient: recipient.clone(),
                },
                dem: Dem::new(&stream_key),
                metadata_0: *metadata_0,
                signature_0: ZeroizingBox::from_slice(sig_slice),
            })));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SecretKey, layout::PREFIX, vectors::ENCRYPTION};

    #[test]
    fn reference_recipient_entries() {
        for v in ENCRYPTION {
            let cm = v.bytes("cm");
            let z = v.bytes("z");
            for i in v.recipient_indices() {
                let receiver = v.recipient_secret(i);
                let pairs = receiver.receiver_entries().unwrap();
                let keys = derive(&v.bytes(&format!("ss_{i}")), &cm, pairs[0].1);
                assert_eq!(keys[..64], v.bytes::<64>(&format!("rcm_{i}")));
                assert_eq!(keys[64..], v.bytes::<32>(&format!("w_{i}")));
                let offset = PREFIX + i * RECIPIENT_ENTRY_SIZE;
                let encoded = v.bytes_at("header", offset);
                let entry = wrap(&encoded, &keys, &cm, &z);
                assert_eq!(entry, v.bytes_at("header", offset));
            }
        }
    }

    #[test]
    fn a_valid_rewrap_of_a_different_message_secret_does_not_match() {
        let v = &ENCRYPTION[4];
        let receiver = v.recipient_secret(0);
        let pairs = receiver.receiver_entries().unwrap();
        let sender = SecretKey::from_slh_seed(&v.bytes("sender_slh_seed")).identity();
        let cm = v.bytes("cm");
        let manifest: [u8; MANIFEST_SIZE] = v.bytes_at("header", 64);
        let keys = derive(&v.bytes("ss_0"), &cm, pairs[0].1);
        let encoded = v.bytes_at::<ENCODED_SIZE>("header", PREFIX);
        let original = wrap(&encoded, &keys, &cm, &v.bytes("z"));
        let mut senders = HashSet::new();
        senders.insert(sender);
        assert!(
            find(&original, &cm, &manifest, &pairs, &senders)
                .unwrap()
                .is_some()
        );

        let mut changed_z = v.bytes::<64>("z");
        changed_z[0] ^= 1;
        let rewrapped = wrap(&encoded, &keys, &cm, &changed_z);
        assert!(
            find(&rewrapped, &cm, &manifest, &pairs, &senders)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn same_identity_distinct_kem_keys_are_accepted() {
        let mut key = SecretKey::from_slh_seed(&[5; 96]);
        let r1 = key.add_kem_seed(&[10; 64], 0, 100).unwrap().recipient();
        let r2 = key.add_kem_seed(&[11; 64], 0, 100).unwrap().recipient();
        assert_eq!(r1.identity(), r2.identity());
        assert!(assign(&[r1.clone(), r2], 2).is_ok());
        assert!(matches!(
            assign(&[r1.clone(), r1], 2),
            Err(Error::InvalidRecipients)
        ));
    }
}
