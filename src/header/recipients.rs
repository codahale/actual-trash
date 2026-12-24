//! Recipient placement, wrapping, and ordered discovery (§§5.2, 6.2).
use std::collections::HashMap;

use subtle::ConstantTimeEq;
use verified_garbage::{error::MlKemError, hashes::sha512::Sha512, kdf::hkdf::Hkdf};
use zeroize::Zeroizing;

use super::{MANIFEST_SIZE, METADATA_SIZE, MessageKeys, open_gcm, seal_gcm};
use crate::{
    Error, Identities, PublicKey, SecretKey,
    dem::Dem,
    kemeleon::{self, ENCODED_SIZE},
    keys::hkdf_expand,
    layout::RECIPIENT_ENTRY_SIZE,
    signature::ML_DSA_SIGNATURE_SIZE,
};

const RECIPIENT_LABEL: &[u8] = b"actual-trash-v1 kdf:recipient";
const WRAPPED_SIZE: usize = 64 + 16;

pub(super) struct Matched {
    pub(super) identities: Identities,
    pub(super) dem: Dem,
    pub(super) metadata_0: [u8; METADATA_SIZE],
    pub(super) signature_0: [u8; ML_DSA_SIGNATURE_SIZE],
}

pub(super) fn assign(
    recipients: &[PublicKey],
    padded_recipient_count: usize,
) -> Result<Vec<Option<&PublicKey>>, Error> {
    if recipients.is_empty() || recipients.len() > padded_recipient_count {
        return Err(Error::InvalidRecipients);
    }
    let mut recipient_entries = Vec::with_capacity(padded_recipient_count);
    recipient_entries.extend(recipients.iter().map(Some));
    recipient_entries.sort_unstable_by_key(|recipient| {
        recipient.map(|pk| (pk.ek().as_bytes(), pk.vk().as_bytes()))
    });
    if recipient_entries.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(Error::InvalidRecipients);
    }
    recipient_entries.resize(padded_recipient_count, None);
    // Shuffle real and dummy recipients together. Reject out-of-range draws to
    // give each remaining position exactly the same probability. Each draw
    // needs at most 16 bits (MAX_RECIPIENTS == 65535), so buffer 256 bytes per
    // OS entropy call.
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

fn recipient_info(cm: &[u8; 64], recipient: &PublicKey) -> [u8; RECIPIENT_LABEL.len() + 64 + 64] {
    let mut info = [0; RECIPIENT_LABEL.len() + 64 + 64];
    let a = RECIPIENT_LABEL.len();
    info[..a].copy_from_slice(RECIPIENT_LABEL);
    info[a..a + 64].copy_from_slice(cm);
    info[a + 64..].copy_from_slice(recipient.hash());
    info
}

fn derive(ss: &[u8; 32], cm: &[u8; 64], recipient: &PublicKey) -> Zeroizing<[u8; 96]> {
    hkdf_expand(&Hkdf::new(None, ss), &recipient_info(cm, recipient))
}

fn aad(cm: &[u8; 64], rcm: &[u8]) -> [u8; 128] {
    let mut bytes = [0; 128];
    bytes[..64].copy_from_slice(cm);
    bytes[64..].copy_from_slice(rcm);
    bytes
}

pub(super) fn generate(
    recipient: Option<&PublicKey>,
    cm: &[u8; 64],
    z: &[u8; 64],
) -> Result<[u8; RECIPIENT_ENTRY_SIZE], Error> {
    let Some(pk) = recipient else {
        let mut dummy = [0; RECIPIENT_ENTRY_SIZE];
        getrandom::fill(&mut dummy).map_err(|_| Error::Randomness)?;
        return Ok(dummy);
    };
    let (ss, ct) = pk.ek().encapsulate().map_err(|e| match e {
        MlKemError::Randomness => Error::Randomness,
        _ => Error::Cryptography,
    })?;
    let keys = derive(&Zeroizing::new(ss), cm, pk);
    let encoded = kemeleon::encode(&ct)?;
    Ok(wrap(&encoded, &keys, cm, z))
}

fn wrap(
    encoded: &[u8; ENCODED_SIZE],
    keys: &[u8; 96],
    cm: &[u8; 64],
    z: &[u8; 64],
) -> [u8; RECIPIENT_ENTRY_SIZE] {
    let (rcm, key) = keys.split_at(64);
    let mut entry = [0; RECIPIENT_ENTRY_SIZE];
    let (ec, rest) = entry.split_at_mut(ENCODED_SIZE);
    let (commitment, wrapped) = rest.split_at_mut(64);
    ec.copy_from_slice(encoded);
    commitment.copy_from_slice(rcm);
    wrapped[..64].copy_from_slice(z);
    seal_gcm(key.try_into().unwrap(), &aad(cm, rcm), wrapped);
    entry
}

pub(super) fn find(
    entry: &[u8; RECIPIENT_ENTRY_SIZE],
    cm: &[u8; 64],
    manifest_sealed: &[u8; MANIFEST_SIZE],
    receivers: &[SecretKey],
    senders: &HashMap<[u8; 64], &PublicKey>,
) -> Result<Option<Box<Matched>>, Error> {
    let (encoded, rest) = entry.split_first_chunk::<ENCODED_SIZE>().unwrap();
    let (rcm, wrapped) = rest.split_at(64);
    let ct = kemeleon::decode(encoded);
    for receiver in receivers {
        let ss = Zeroizing::new(
            receiver
                .dk()
                .decapsulate(&ct)
                .map_err(|_| Error::InvalidMessage)?,
        );
        let info = recipient_info(cm, receiver.as_ref());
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
        let pkh_s: &[u8; 64] = metadata_0[..64].try_into().unwrap();
        let cm_check = MessageKeys::derive_cm_from(&z_hkdf, pkh_s);
        if !bool::from(cm_check.ct_eq(cm)) {
            continue;
        }
        if let Some(&sender) = senders.get(pkh_s) {
            return Ok(Some(Box::new(Matched {
                identities: Identities {
                    sender: sender.clone(),
                    recipient: receiver.public_key(),
                },
                dem: Dem::new(&stream_key),
                metadata_0: *metadata_0,
                signature_0: sig_slice.try_into().unwrap(),
            })));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{layout::PREFIX, vectors::ENCRYPTION};

    #[test]
    fn reference_recipient_entries() {
        for v in ENCRYPTION {
            let cm = v.bytes("cm");
            let z = v.bytes("z");
            for i in v.recipient_indices() {
                let pk = SecretKey::from_seed(&v.bytes(&format!("recipient_{i}"))).unwrap();
                let keys = derive(&v.bytes(&format!("ss_{i}")), &cm, pk.as_ref());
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
        let receiver = SecretKey::from_seed(&v.bytes("recipient_0")).unwrap();
        let sender = SecretKey::from_seed(&v.bytes("sender"))
            .unwrap()
            .public_key();
        let cm = v.bytes("cm");
        let manifest: [u8; MANIFEST_SIZE] = v.bytes_at("header", 64);
        let keys = derive(&v.bytes("ss_0"), &cm, receiver.as_ref());
        let encoded = v.bytes_at::<ENCODED_SIZE>("header", PREFIX);
        let original = wrap(&encoded, &keys, &cm, &v.bytes("z"));
        let mut senders = HashMap::new();
        senders.insert(*sender.hash(), &sender);
        assert!(
            find(
                &original,
                &cm,
                &manifest,
                std::slice::from_ref(&receiver),
                &senders
            )
            .unwrap()
            .is_some()
        );

        let mut changed_z = v.bytes::<64>("z");
        changed_z[0] ^= 1;
        let rewrapped = wrap(&encoded, &keys, &cm, &changed_z);
        assert!(
            find(&rewrapped, &cm, &manifest, &[receiver], &senders)
                .unwrap()
                .is_none()
        );
    }
}
