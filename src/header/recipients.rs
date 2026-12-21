//! Recipient placement, wrapping and ordered discovery (§§5.2, 6.2).
use subtle::ConstantTimeEq;
use verified_garbage::{error::MlKemError, kdf::hkdf::Hkdf};
use zeroize::Zeroizing;

use super::{MessageKeys, open, seal};
use crate::{
    Error, Identities, PublicKey, SecretKey,
    kemeleon::{self, ENCODED_SIZE},
    keys::hkdf_expand,
    layout::RECIPIENT_ENTRY_SIZE,
};

const RECIPIENT: &[u8] = b"actual-trash-v2 recipient";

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
    // give each remaining position exactly the same probability.
    for n in (2..=padded_recipient_count).rev() {
        let mask = n.next_power_of_two() - 1;
        loop {
            let i = getrandom::u32().map_err(|_| Error::Randomness)? as usize & mask;
            if i < n {
                recipient_entries.swap(i, n - 1);
                break;
            }
        }
    }
    Ok(recipient_entries)
}

fn derive(ss: &[u8; 32], recipient: &PublicKey) -> Zeroizing<[u8; 96]> {
    let mut info = [0; RECIPIENT.len() + 64];
    info[..RECIPIENT.len()].copy_from_slice(RECIPIENT);
    info[RECIPIENT.len()..].copy_from_slice(recipient.hash());
    hkdf_expand(&Hkdf::new(None, ss), &info)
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
    z: &[u8; 32],
) -> Result<[u8; RECIPIENT_ENTRY_SIZE], Error> {
    let Some(pk) = recipient else {
        let mut filler = [0; RECIPIENT_ENTRY_SIZE];
        getrandom::fill(&mut filler).map_err(|_| Error::Randomness)?;
        return Ok(filler);
    };
    let (ss, ct) = pk.ek().encapsulate().map_err(|e| match e {
        MlKemError::Randomness => Error::Randomness,
        _ => Error::Cryptography,
    })?;
    let keys = derive(&Zeroizing::new(ss), pk);
    let encoded = kemeleon::encode(&ct)?;
    Ok(wrap(&encoded, &keys, cm, z))
}

fn wrap(
    encoded: &[u8; ENCODED_SIZE],
    keys: &[u8; 96],
    cm: &[u8; 64],
    z: &[u8; 32],
) -> [u8; RECIPIENT_ENTRY_SIZE] {
    let (rcm, key) = keys.split_at(64);
    let mut recipient_entry = [0; RECIPIENT_ENTRY_SIZE];
    let (ec, rest) = recipient_entry.split_at_mut(ENCODED_SIZE);
    let (commitment, wrapped) = rest.split_at_mut(64);
    ec.copy_from_slice(encoded);
    commitment.copy_from_slice(rcm);
    wrapped[..32].copy_from_slice(z);
    seal(key.try_into().unwrap(), &aad(cm, rcm), wrapped);
    recipient_entry
}

pub(super) fn find(
    recipient_entry: &[u8; RECIPIENT_ENTRY_SIZE],
    cm: &[u8; 64],
    receivers: &[SecretKey],
    senders: &[PublicKey],
) -> Result<Option<(Identities, MessageKeys)>, Error> {
    let (encoded, rest) = recipient_entry.split_first_chunk::<ENCODED_SIZE>().unwrap();
    let (rcm, wrapped) = rest.split_at(64);
    let ct = kemeleon::decode(encoded);
    for receiver in receivers {
        let ss = Zeroizing::new(
            receiver
                .dk()
                .decapsulate(&ct)
                .map_err(|_| Error::InvalidMessage)?,
        );
        let keys = derive(&ss, receiver.as_ref());
        let (expected, key) = keys.split_at(64);
        if !bool::from(expected.ct_eq(rcm)) {
            continue;
        }
        let mut copy = Zeroizing::new(<[u8; 48]>::try_from(wrapped).unwrap());
        let Ok(z) = open(key.try_into().unwrap(), &aad(cm, rcm), &mut *copy) else {
            continue;
        };
        let hkdf = Hkdf::new(None, z);
        for sender in senders {
            let keys = MessageKeys::derive(&hkdf, sender);
            if bool::from(keys.cm.ct_eq(cm)) {
                let matched = Identities {
                    sender: sender.clone(),
                    recipient: receiver.public_key(),
                };
                return Ok(Some((matched, keys)));
            }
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
            for i in v.recipient_indices() {
                let pk = SecretKey::from_seed(&v.bytes(&format!("recipient_{i}"))).unwrap();
                let keys = derive(&v.bytes(&format!("ss_{i}")), pk.as_ref());
                assert_eq!(keys[..64], v.bytes::<64>(&format!("rcm_{i}")));
                assert_eq!(keys[64..], v.bytes::<32>(&format!("w_{i}")));
                let offset = PREFIX + usize::from(i) * RECIPIENT_ENTRY_SIZE;
                let encoded = v.bytes_at("header", offset);
                let recipient_entry = wrap(&encoded, &keys, &v.bytes("cm"), &v.bytes("z"));
                assert_eq!(recipient_entry, v.bytes_at("header", offset));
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
        let keys = derive(&v.bytes("ss_0"), receiver.as_ref());
        let encoded = v.bytes_at::<ENCODED_SIZE>("header", PREFIX);
        let cm = v.bytes("cm");
        let original = wrap(&encoded, &keys, &cm, &v.bytes("z"));
        assert!(
            find(
                &original,
                &cm,
                std::slice::from_ref(&receiver),
                std::slice::from_ref(&sender)
            )
            .unwrap()
            .is_some()
        );

        let mut changed_z = v.bytes::<32>("z");
        changed_z[0] ^= 1;
        let rewrapped = wrap(&encoded, &keys, &cm, &changed_z);
        assert!(
            find(&rewrapped, &cm, &[receiver], &[sender])
                .unwrap()
                .is_none()
        );
    }
}
