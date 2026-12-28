//! Recipient placement, wrapping, and ordered discovery (§§5.2, 6.2).
use std::io::Write;

use rayon::prelude::*;
use subtle::ConstantTimeEq;
use verified_garbage::{
    error::MlKemError,
    mlkem1024::{DecapsulationKey1024, EncapsulationKey1024},
};
use zeroize::Zeroizing;

use super::{MANIFEST_SIZE, METADATA_SIZE, MessageKeys, open_gcm, region_hasher, seal_gcm};
use crate::{
    Error, Identity, boxed,
    dem::Dem,
    kemeleon::{self, ENCODED_SIZE},
    keys::{
        MLDSA_PUBLIC_KEY_SIZE, MLDSA_SIGNATURE_SIZE, hkdf_expand, hkdf_extract, pkh_kem,
        pkh_mldsa_bytes,
    },
    layout::RECIPIENT_ENTRY_SIZE,
};

const RECIPIENT_LABEL: &[u8] = b"actual-trash-v1 kdf:recipient";
const WRAPPED_SIZE: usize = 64 + 16;

pub(super) struct Matched {
    pub(super) sender_id: Identity,
    pub(super) recipient: (Identity, EncapsulationKey1024),
    pub(super) dem: Dem,
    manifest_plain: Box<[u8; MANIFEST_SIZE]>,
}

impl Matched {
    pub(super) fn manifest_meta(&self) -> &[u8; METADATA_SIZE] {
        self.manifest_plain[..METADATA_SIZE].try_into().unwrap()
    }

    pub(super) fn header_sig(&self) -> &[u8; MLDSA_SIGNATURE_SIZE] {
        self.manifest_plain[METADATA_SIZE..METADATA_SIZE + MLDSA_SIGNATURE_SIZE]
            .try_into()
            .unwrap()
    }
}

/// Serialized recipient region `R` stored in wire order (§§5.2, 6.1).
pub(super) struct Region {
    entries: Vec<[u8; RECIPIENT_ENTRY_SIZE]>,
}

impl Region {
    pub(super) fn build(
        assignment: &[Option<(Identity, &EncapsulationKey1024)>],
        cm: &[u8; 64],
        z: &[u8; 64],
    ) -> Result<(Self, [u8; 64]), Error> {
        let mut entries = vec![[0u8; RECIPIENT_ENTRY_SIZE]; assignment.len()];
        let fill_slot = |(entry_out, slot): (
            &mut [u8; RECIPIENT_ENTRY_SIZE],
            &Option<(Identity, &EncapsulationKey1024)>,
        )|
         -> Result<(), Error> {
            match slot {
                Some((id, ek)) => generate_real_into(id, ek, cm, z, entry_out),
                None => getrandom::fill(entry_out).map_err(|_| Error::Randomness),
            }
        };
        let real_count = assignment.iter().filter(|slot| slot.is_some()).count();
        if real_count >= 4 && rayon::current_num_threads() > 1 {
            entries
                .par_iter_mut()
                .zip(assignment)
                .try_for_each(fill_slot)?;
        } else {
            for pair in entries.iter_mut().zip(assignment) {
                fill_slot(pair)?;
            }
        }

        let mut hasher = region_hasher();
        hasher.update(entries.as_flattened());
        Ok((Self { entries }, hasher.finalize()))
    }

    pub(crate) fn write_to(&self, output: &mut (impl Write + ?Sized)) -> Result<(), Error> {
        output.write_all(self.entries.as_flattened())?;
        Ok(())
    }
}

pub(super) fn assign<'a>(
    recipients: &[(Identity, &'a EncapsulationKey1024)],
    padded_recipient_count: usize,
) -> Result<Vec<Option<(Identity, &'a EncapsulationKey1024)>>, Error> {
    if recipients.is_empty() || recipients.len() > padded_recipient_count {
        return Err(Error::InvalidRecipients);
    }
    let mut recipient_entries = Vec::with_capacity(padded_recipient_count);
    recipient_entries.extend(recipients.iter().copied().map(Some));
    // Reject duplicate recipient targets `(id_R, ek_R)`; one identity `id_R` may
    // appear with distinct encapsulation keys and one encapsulation key `ek_R`
    // may appear under distinct identities (§§2.1, 6.1).
    recipient_entries.sort_unstable_by(|a, b| match (a, b) {
        (Some((id_a, ek_a)), Some((id_b, ek_b))) => id_a
            .as_bytes()
            .cmp(id_b.as_bytes())
            .then_with(|| ek_a.as_bytes().cmp(ek_b.as_bytes())),
        _ => unreachable!(),
    });
    if recipient_entries.windows(2).any(|pair| pair[0] == pair[1]) {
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
    id: &Identity,
    pkh: &[u8; 64],
) -> [u8; RECIPIENT_LABEL.len() + 64 + 64 + 64] {
    let mut info = [0; RECIPIENT_LABEL.len() + 64 + 64 + 64];
    let a = RECIPIENT_LABEL.len();
    info[..a].copy_from_slice(RECIPIENT_LABEL);
    info[a..a + 64].copy_from_slice(cm);
    info[a + 64..a + 128].copy_from_slice(id.as_bytes());
    info[a + 128..].copy_from_slice(pkh);
    info
}

fn derive(ss: &[u8; 32], cm: &[u8; 64], id: &Identity, pkh: &[u8; 64]) -> Zeroizing<[u8; 96]> {
    hkdf_expand(&hkdf_extract(ss), &recipient_info(cm, id, pkh))
}

fn aad(cm: &[u8; 64], rcm: &[u8]) -> [u8; 128] {
    let mut bytes = [0; 128];
    bytes[..64].copy_from_slice(cm);
    bytes[64..].copy_from_slice(rcm);
    bytes
}

#[cfg(test)]
pub(super) fn generate_real(
    id: &Identity,
    ek: &EncapsulationKey1024,
    cm: &[u8; 64],
    z: &[u8; 64],
) -> Result<[u8; RECIPIENT_ENTRY_SIZE], Error> {
    let mut entry = [0; RECIPIENT_ENTRY_SIZE];
    generate_real_into(id, ek, cm, z, &mut entry)?;
    Ok(entry)
}

fn generate_real_into(
    id: &Identity,
    ek: &EncapsulationKey1024,
    cm: &[u8; 64],
    z: &[u8; 64],
    out: &mut [u8; RECIPIENT_ENTRY_SIZE],
) -> Result<(), Error> {
    let (ss, ct) = ek.encapsulate().map_err(|e| match e {
        MlKemError::Randomness => Error::Randomness,
        _ => Error::Cryptography,
    })?;
    let pkh = pkh_kem(ek);
    let keys = derive(&Zeroizing::new(ss), cm, id, &pkh);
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
    receivers: &[(Identity, &DecapsulationKey1024, [u8; 64])],
) -> Result<Option<Box<Matched>>, Error> {
    let (encoded, rest) = entry.split_first_chunk::<ENCODED_SIZE>().unwrap();
    let (rcm, wrapped) = rest.split_at(64);
    let ct = kemeleon::decode(encoded);
    for (id, dk, pkh) in receivers {
        let ss = Zeroizing::new(dk.decapsulate(&ct).map_err(|_| Error::InvalidMessage)?);
        let info = recipient_info(cm, id, pkh);
        let hkdf = hkdf_extract(&*ss);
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
        let z_hkdf = hkdf_extract(z);
        let (stream_key, manifest_key) = MessageKeys::derive_keys_from(&z_hkdf);
        let mut manifest_plain = boxed::from_slice::<MANIFEST_SIZE>(manifest_sealed);
        let Ok(plain) = open_gcm(&manifest_key, cm, &mut *manifest_plain) else {
            continue;
        };
        let vk_s_bytes: &[u8; MLDSA_PUBLIC_KEY_SIZE] =
            plain[..MLDSA_PUBLIC_KEY_SIZE].try_into().unwrap();
        let sender_id = Identity::from_bytes(pkh_mldsa_bytes(vk_s_bytes));
        let cm_check = MessageKeys::derive_cm_from(&z_hkdf, &sender_id);
        if !bool::from(cm_check.ct_eq(cm)) {
            continue;
        }
        return Ok(Some(Box::new(Matched {
            sender_id,
            recipient: (*id, dk.encapsulation_key().clone()),
            dem: Dem::new(&stream_key),
            manifest_plain,
        })));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SigningKey87, layout::PREFIX, vectors::ENCRYPTION};

    #[test]
    fn reference_recipient_entries() {
        for v in ENCRYPTION {
            let cm = v.bytes("cm");
            let z = v.bytes("z");
            for i in v.recipient_indices() {
                let (id, dk) = v.recipient_secret(i);
                let pkh = pkh_kem(dk.encapsulation_key());
                let keys = derive(&v.bytes(&format!("ss_{i}")), &cm, &id, &pkh);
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
        let (id, dk) = v.recipient_secret(0);
        let pkh = pkh_kem(dk.encapsulation_key());
        let pairs = [(id, &dk, pkh)];
        let cm = v.bytes("cm");
        let manifest: [u8; MANIFEST_SIZE] = v.bytes_at("header", 64);
        let keys = derive(&v.bytes("ss_0"), &cm, &id, &pkh);
        let encoded = v.bytes_at::<ENCODED_SIZE>("header", PREFIX);
        let original = wrap(&encoded, &keys, &cm, &v.bytes("z"));
        assert!(find(&original, &cm, &manifest, &pairs).unwrap().is_some());

        let mut changed_z = v.bytes::<64>("z");
        changed_z[0] ^= 1;
        let rewrapped = wrap(&encoded, &keys, &cm, &changed_z);
        assert!(find(&rewrapped, &cm, &manifest, &pairs).unwrap().is_none());
    }

    #[test]
    fn same_identity_distinct_kem_keys_are_accepted() {
        let sk = SigningKey87::from_seed(&[5; 32]).unwrap();
        let dk1 = DecapsulationKey1024::from_seed(&[10; 64]).unwrap();
        let dk2 = DecapsulationKey1024::from_seed(&[11; 64]).unwrap();
        let id = Identity::from(sk.verifying_key());
        let r1 = (id, dk1.encapsulation_key());
        let r2 = (id, dk2.encapsulation_key());
        assert!(assign(&[r1, r2], 2).is_ok());
        assert!(matches!(
            assign(&[r1, r1], 2),
            Err(Error::InvalidRecipients)
        ));
    }
}
