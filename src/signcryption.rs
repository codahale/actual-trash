//! Multi-recipient signcryption (§5–6).
use std::io::{self, Read, Seek, SeekFrom, Write};

use rayon::prelude::*;
use subtle::ConstantTimeEq;
use tempfile::{SpooledTempFile, spooled_tempfile};
use verified_garbage::{
    aead::aes_gcm::AesGcm,
    error::{MlDsaError, MlKemError},
    hashes::sha512::Sha512,
    kdf::hkdf::Hkdf,
    mlkem1024::EncapsulationKey1024,
};
use zeroize::Zeroizing;

use crate::{
    Error, PublicKey, SEGMENT_SIZE, SIGNATURE_SIZE, SecretKey,
    dem::{Dem, MAX_LENGTH},
    digest::{batches, leaf, transcript},
};

const MAX_BLOCKS: usize = 1024;
const CT: usize = EncapsulationKey1024::CIPHERTEXT_SIZE;
const BLOCK: usize = CT + 64 + 32 + 16;
const FIXED: usize = 1 + 2 + 64;
const TRAILER: usize = SIGNATURE_SIZE + 16;
const MESSAGE: &[u8] = b"actual-trash-v1 message";
const RECIPIENT: &[u8] = b"actual-trash-v1 recipient";
const CONTEXT: &[u8] = b"actual-trash-v1 signcryption";
const NONCE: &[u8; 12] = &[0; 12];

/// The authenticated sender and the first matching recipient in wire order.
#[derive(Debug, PartialEq, Eq)]
pub struct Identities {
    pub sender: PublicKey,
    pub recipient: PublicKey,
}

fn derive<const N: usize>(
    secret: &[u8; 32],
    label: &[u8],
    pk_hash: &[u8; 64],
) -> Zeroizing<[u8; N]> {
    let mut output = Zeroizing::new([0; N]);
    Hkdf::<Sha512>::new(None, secret)
        .expand(&[label, pk_hash].concat(), &mut *output)
        .unwrap();
    output
}

fn wrap_aad(cm: &[u8], rcm: &[u8]) -> [u8; 128] {
    let mut aad = [0; 128];
    aad[..64].copy_from_slice(cm);
    aad[64..].copy_from_slice(rcm);
    aad
}

fn shuffled(recipients: &[PublicKey]) -> Result<Vec<&PublicKey>, Error> {
    if !(1..=MAX_BLOCKS).contains(&recipients.len()) {
        return Err(Error::InvalidRecipients);
    }
    let mut keys: Vec<_> = recipients.iter().collect();
    keys.sort_unstable_by_key(|pk| (pk.ek.as_bytes(), pk.vk.as_bytes()));
    if keys.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(Error::InvalidRecipients);
    }
    for n in (2..=keys.len()).rev() {
        // Fisher–Yates with rejection sampling to avoid modulo bias.
        let mask = n.next_power_of_two() - 1;
        loop {
            let i = getrandom::u32().map_err(|_| Error::Randomness)? as usize & mask;
            if i < n {
                keys.swap(i, n - 1);
                break;
            }
        }
    }
    Ok(keys)
}

fn append_block(
    header: &mut Vec<u8>,
    pk: &PublicKey,
    z: &[u8; 32],
    ss: &[u8; 32],
    ct: &[u8; CT],
) -> Result<(), Error> {
    let keys = derive::<96>(ss, RECIPIENT, &pk.hash());
    let (rcm, w) = keys.split_at(64);
    let aad = wrap_aad(&header[3..FIXED], rcm);
    let mut wrapped = Zeroizing::new(*z);
    let tag = AesGcm::new(w)
        .unwrap()
        .encrypt_in_place(NONCE, &aad, &mut *wrapped)
        .map_err(|_| Error::Cryptography)?;
    header.extend_from_slice(ct);
    header.extend_from_slice(rcm);
    header.extend_from_slice(&*wrapped);
    header.extend_from_slice(&tag);
    Ok(())
}

/// Encrypt in one pass. Discard partial output if any step fails.
pub fn encrypt(
    sender: &SecretKey,
    recipients: &[PublicKey],
    body: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let recipients = shuffled(recipients)?;
    let mut z = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *z).map_err(|_| Error::Randomness)?;
    let keys = derive::<128>(&z, MESSAGE, &sender.public_key().hash());
    let mut header = Vec::with_capacity(FIXED + BLOCK * recipients.len());
    header.push(1);
    header.extend_from_slice(&(recipients.len() as u16).to_be_bytes());
    header.extend_from_slice(&keys[..64]);
    for recipient in recipients {
        let (ss, ct) = recipient.ek.encapsulate().map_err(|e| match e {
            MlKemError::Randomness => Error::Randomness,
            _ => Error::Cryptography,
        })?;
        append_block(&mut header, recipient, &z, &Zeroizing::new(ss), &ct)?;
    }
    drop(z);
    output.write_all(&header)?;
    let dem = Dem::new(keys[64..96].try_into().unwrap());
    // One excess byte is enough for the DEM to reject an oversized body.
    let body = body.take(MAX_LENGTH + 1);
    let (d, _) = transcript(&header, body, &mut [], Some(&dem), |chunk, _| {
        output.write_all(chunk)
    })?;
    let mut sig = Zeroizing::new(sender.sk.sign(&d, CONTEXT).map_err(|err| match err {
        MlDsaError::Randomness => Error::Randomness,
        _ => Error::Cryptography,
    })?);
    let tag = AesGcm::new(&keys[96..])
        .unwrap()
        .encrypt_in_place(NONCE, &d, &mut *sig)
        .map_err(|_| Error::Cryptography)?;
    output.write_all(&*sig)?;
    output.write_all(&tag)?;
    output.flush()?;
    Ok(())
}

fn read_header(input: &mut impl Read) -> Result<Vec<u8>, Error> {
    let mut prefix = [0; 3];
    input.read_exact(&mut prefix)?;
    let count = u16::from_be_bytes([prefix[1], prefix[2]]) as usize;
    if prefix[0] != 1 || !(1..=MAX_BLOCKS).contains(&count) {
        return Err(Error::InvalidMessage);
    }
    let mut header = vec![0; FIXED + count * BLOCK];
    header[..3].copy_from_slice(&prefix);
    input.read_exact(&mut header[3..])?;
    Ok(header)
}

fn find_match(
    header: &[u8],
    identities: &[SecretKey],
    senders: &[PublicKey],
) -> Result<(Identities, Zeroizing<[u8; 128]>), Error> {
    let cm = &header[3..FIXED];
    let recipients: Vec<_> = identities
        .iter()
        .map(|key| key.public_key().hash())
        .collect();
    for block in header[FIXED..].as_chunks::<BLOCK>().0 {
        let (ct, rest) = block.split_first_chunk::<CT>().unwrap();
        let (rcm, wrapped) = rest.split_at(64);
        for (receiver, hash) in identities.iter().zip(&recipients) {
            let ss = Zeroizing::new(
                receiver
                    .dk
                    .decapsulate(ct)
                    .map_err(|_| Error::InvalidMessage)?,
            );
            let keys = derive::<96>(&ss, RECIPIENT, hash);
            if !bool::from(keys[..64].ct_eq(rcm)) {
                continue;
            }
            let mut z = Zeroizing::new([0; 32]);
            z.copy_from_slice(&wrapped[..32]);
            if AesGcm::new(&keys[64..])
                .unwrap()
                .decrypt_in_place(
                    NONCE,
                    &wrap_aad(cm, rcm),
                    &mut *z,
                    wrapped[32..].try_into().unwrap(),
                )
                .is_err()
            {
                continue;
            }
            for sender in senders {
                let message = derive::<128>(&z, MESSAGE, &sender.hash());
                if bool::from(message[..64].ct_eq(cm)) {
                    return Ok((
                        Identities {
                            sender: sender.clone(),
                            recipient: receiver.public_key(),
                        },
                        message,
                    ));
                }
            }
        }
    }
    Err(Error::InvalidMessage)
}

// Only authentication can create the state that releases plaintext.
struct Authenticated {
    identities: Identities,
    dem: Dem,
    length: u64,
    leaves: SpooledTempFile,
}

fn authenticate(
    identities: &[SecretKey],
    senders: &[PublicKey],
    mut input: impl Read,
    mut copy: impl Write,
) -> Result<Authenticated, Error> {
    if identities.is_empty() || senders.is_empty() {
        return Err(Error::InvalidMessage);
    }
    let header = read_header(&mut input)?;
    let (identities, keys) = find_match(&header, identities, senders)?;
    let mut leaves = spooled_tempfile(SEGMENT_SIZE);
    let mut trailer = Zeroizing::new([0; TRAILER]);
    let (d, length) = transcript(
        &header,
        input.take(MAX_LENGTH + TRAILER as u64 + 1),
        &mut *trailer,
        None,
        |chunk, hash| {
            leaves.write_all(hash)?;
            copy.write_all(chunk)
        },
    )?;
    if length > MAX_LENGTH {
        return Err(Error::InvalidMessage);
    }
    let (sig, tag) = trailer.split_at_mut(SIGNATURE_SIZE);
    AesGcm::new(&keys[96..])
        .unwrap()
        .decrypt_in_place(NONCE, &d, sig, (&*tag).try_into().unwrap())
        .map_err(|_| Error::InvalidMessage)?;
    identities
        .sender
        .vk
        .verify(&d, CONTEXT, (&*sig).try_into().unwrap())
        .map_err(|_| Error::InvalidMessage)?;
    leaves.rewind()?;
    Ok(Authenticated {
        identities,
        dem: Dem::new(keys[64..96].try_into().unwrap()),
        length,
        leaves,
    })
}

impl Authenticated {
    fn release(mut self, input: impl Read, mut output: impl Write) -> Result<Identities, Error> {
        // The source can change between passes. Check each buffered segment
        // against the authenticated digest list before decrypting those bytes.
        let n = batches(input.take(self.length), &mut [], |base, bytes| {
            let mut expected = vec![[0; 64]; bytes.len().div_ceil(SEGMENT_SIZE)];
            self.leaves.read_exact(expected.as_flattened_mut())?;
            bytes
                .par_chunks_mut(SEGMENT_SIZE)
                .zip(expected)
                .enumerate()
                .try_for_each(|(i, (segment, hash))| {
                    if leaf(segment) != hash {
                        return Err(Error::InvalidMessage);
                    }
                    self.dem.apply_segment(base + i as u64, segment)
                })?;
            output.write_all(bytes)?;
            Ok(())
        })?;
        if n != self.length {
            return Err(Error::InvalidMessage);
        }
        output.flush()?;
        Ok(self.identities)
    }
}

fn rejection(error: Error) -> Error {
    match error {
        Error::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof => Error::InvalidMessage,
        other => other,
    }
}

/// Decrypt a pipe or stream. Retain the ciphertext privately until authenticated.
pub fn decrypt(
    identities: &[SecretKey],
    senders: &[PublicKey],
    input: impl Read,
    output: impl Write,
) -> Result<Identities, Error> {
    let mut ciphertext = spooled_tempfile(SEGMENT_SIZE);
    let authenticated =
        authenticate(identities, senders, input, &mut ciphertext).map_err(rejection)?;
    ciphertext.rewind()?;
    authenticated.release(ciphertext, output)
}

/// Decrypt from the current position to EOF without spooling the ciphertext.
/// On success the reader is positioned just past the authenticated trailer.
pub fn decrypt_seekable(
    identities: &[SecretKey],
    senders: &[PublicKey],
    mut input: impl Read + Seek,
    output: impl Write,
) -> Result<Identities, Error> {
    let authenticated =
        authenticate(identities, senders, &mut input, io::sink()).map_err(rejection)?;
    input.seek(SeekFrom::Current(
        -((authenticated.length + TRAILER as u64) as i64),
    ))?;
    let matched = authenticated.release(&mut input, output)?;
    input.seek(SeekFrom::Current(TRAILER as i64))?;
    Ok(matched)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::{ENCRYPTION, REJECT};
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn first_matching_recipient_in_wire_order(
            wire in prop::sample::subsequence(vec![1u8, 2, 3, 4, 5], 1..=5).prop_shuffle(),
            candidates in prop::collection::vec(1u8..=6, 0..=8),
        ) {
            let key = |id| SecretKey::from_seed(&[id; 32]).unwrap();
            let sender = key(0).public_key();
            let z = [42; 32];
            let message = derive::<128>(&z, MESSAGE, &sender.hash());
            // Construct the blocks in the generated order, bypassing encrypt's shuffle.
            let mut header = vec![1, 0, wire.len() as u8];
            header.extend_from_slice(&message[..64]);
            for &id in &wire {
                let pk = key(id).public_key();
                let (ss, ct) = pk.ek.encapsulate_internal(&[id; 32]).unwrap();
                append_block(&mut header, &pk, &z, &ss, &ct).unwrap();
            }

            let identities: Vec<_> = candidates.iter().copied().map(key).collect();
            let senders = [key(6).public_key(), sender];
            let result = find_match(&header, &identities, &senders);
            if let Some(&id) = wire.iter().find(|id| candidates.contains(id)) {
                let (matched, _) = result.unwrap();
                prop_assert!(matched.recipient == key(id).public_key());
                prop_assert!(matched.sender == senders[1]);
            } else {
                prop_assert!(matches!(result, Err(Error::InvalidMessage)));
            }
        }
    }

    #[test]
    fn recipient_equality_uses_both_keys() {
        let a = SecretKey::from_seed(&[1; 32]).unwrap().public_key();
        let b = SecretKey::from_seed(&[2; 32]).unwrap().public_key();
        let mixed = PublicKey {
            ek: a.ek.clone(),
            vk: b.vk.clone(),
        };
        let mut recipients = vec![a, mixed, b];
        assert!(shuffled(&recipients).is_ok());
        recipients.push(recipients[0].clone());
        assert!(matches!(
            shuffled(&recipients),
            Err(Error::InvalidRecipients)
        ));
    }

    #[test]
    fn valid_gcm_tag_still_requires_a_valid_sender_signature() {
        let vector = &ENCRYPTION[0];
        let receiver = SecretKey::from_seed(&vector.bytes("recipient_0")).unwrap();
        let sender = SecretKey::from_seed(&vector.bytes("sender")).unwrap();
        let mut message = vector.bytes::<{ FIXED + 2 * BLOCK }>("header").to_vec();
        let trailer = REJECT.bytes::<TRAILER>("trailer");
        message.extend_from_slice(&trailer);
        // Confirm that only the ML-DSA context is wrong.
        let (sig, tag) = trailer.split_at(SIGNATURE_SIZE);
        let mut sig: [u8; SIGNATURE_SIZE] = sig.try_into().unwrap();
        let d = vector.bytes::<64>("d");
        AesGcm::new(&vector.bytes::<32>("a"))
            .unwrap()
            .decrypt_in_place(NONCE, &d, &mut sig, tag.try_into().unwrap())
            .unwrap();
        let pk = sender.public_key();
        let ctx = [b"actual-trash-v1 detached-sig".as_slice(), &pk.hash()].concat();
        pk.vk.verify(&d, &ctx, &sig).unwrap();
        reject(&[receiver], &[pk], &message);
    }

    fn reject(keys: &[SecretKey], senders: &[PublicKey], msg: &[u8]) {
        let mut out = Vec::new();
        let result = decrypt(keys, senders, msg, &mut out);
        assert!(matches!(result, Err(Error::InvalidMessage)));
        assert!(out.is_empty());
        let result = decrypt_seekable(keys, senders, io::Cursor::new(msg), &mut out);
        assert!(matches!(result, Err(Error::InvalidMessage)));
        assert!(out.is_empty());
    }

    #[test]
    fn signcryption_vectors() {
        for v in ENCRYPTION {
            let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
            let z = v.bytes("z");
            let keys = derive::<128>(&z, MESSAGE, &sender.public_key().hash());
            assert_eq!(keys[..64], v.bytes::<64>("cm"));
            assert_eq!(keys[64..96], v.bytes::<32>("k"));
            assert_eq!(keys[96..], v.bytes::<32>("a"));
            let mut header = vec![1, 0, 2];
            header.extend_from_slice(&keys[..64]);
            let mut identities = Vec::new();
            for i in 0..2 {
                let receiver = SecretKey::from_seed(&v.bytes(&format!("recipient_{i}"))).unwrap();
                let pk = receiver.public_key();
                let (ss, ct) = pk
                    .ek
                    .encapsulate_internal(&v.bytes(&format!("m_{i}")))
                    .unwrap();
                assert_eq!(ss, v.bytes(&format!("ss_{i}")));
                let wrapping = derive::<96>(&ss, RECIPIENT, &pk.hash());
                assert_eq!(wrapping[..64], v.bytes::<64>(&format!("rcm_{i}")));
                assert_eq!(wrapping[64..], v.bytes::<32>(&format!("w_{i}")));
                append_block(&mut header, &pk, &z, &ss, &ct).unwrap();
                assert_eq!(
                    header[header.len() - 48..],
                    v.bytes::<48>(&format!("wrapped_{i}"))
                );
                identities.push(receiver);
            }
            assert_eq!(header, v.bytes::<{ FIXED + 2 * BLOCK }>("header"));
            let file = v.file();
            let dem = Dem::new(&v.bytes("k"));
            let mut ciphertext = Vec::new();
            let (d, n) = transcript(
                &header,
                file.as_slice(),
                &mut [],
                Some(&dem),
                |part, hash| {
                    let i = ciphertext.len() / SEGMENT_SIZE;
                    assert_eq!(*hash, v.bytes(&format!("h_{i}")));
                    assert_eq!(*dem.segment_key(i as u64), v.bytes(&format!("k_{i}")));
                    ciphertext.extend_from_slice(part);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(n, file.len() as u64);
            assert_eq!(Sha512::digest(&ciphertext), v.bytes("ciphertext_sha512"));
            assert_eq!(d, v.bytes("d"));
            let mut sig = v.sign(&sender, CONTEXT);
            assert_eq!(sig, v.bytes("signature"));
            let tag = AesGcm::new(&keys[96..])
                .unwrap()
                .encrypt_in_place(NONCE, &d, &mut sig)
                .unwrap();
            let mut msg = header;
            msg.extend_from_slice(&ciphertext);
            msg.extend_from_slice(&sig);
            msg.extend_from_slice(&tag);
            assert_eq!(msg[msg.len() - TRAILER..], v.bytes::<TRAILER>("trailer"));
            assert_eq!(Sha512::digest(&msg), v.bytes("message_sha512"));

            // Wire order wins over the caller's identity order.
            identities.reverse();
            let mut output = Vec::new();
            let senders = [identities[0].public_key(), sender.public_key()];
            let result = decrypt(&identities, &senders, msg.as_slice(), &mut output).unwrap();
            assert_eq!(result.sender, senders[1]);
            assert_eq!(result.recipient, identities[1].public_key());
            assert_eq!(output, file);

            output.clear();
            let result = decrypt_seekable(
                &identities[..1],
                &senders,
                io::Cursor::new(&msg),
                &mut output,
            )
            .unwrap();
            assert_eq!(result.sender, senders[1]);
            assert_eq!(result.recipient, identities[0].public_key());
            assert_eq!(output, file);
            reject(&identities, &senders[..1], &msg);
            reject(&[sender], &senders, &msg);
        }
    }
}
