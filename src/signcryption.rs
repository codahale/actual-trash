//! Multi-recipient signcryption (§5–6).
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::ops::Range;

use rayon::prelude::*;
use subtle::ConstantTimeEq;
use verified_garbage::{
    aead::aes_gcm::AesGcm, error::MlKemError, hashes::sha512::Sha512, kdf::hkdf::Hkdf,
    mlkem1024::EncapsulationKey1024,
};
use zeroize::Zeroizing;

use crate::{
    Error, MAX_PAYLOAD_LEN, MAX_RECIPIENTS, PublicKey, SEGMENT_SIZE, SIGNATURE_SIZE, SecretKey,
    dem::Dem,
    digest::{batches, digest, transcript},
};

// Fixed header and per-recipient block fields (§5).
const VERSION: u8 = 1;
const COUNT: Range<usize> = 1..1 + size_of::<u16>();
const MESSAGE_COMMITMENT: Range<usize> = COUNT.end..COUNT.end + 64;
const FIXED: usize = MESSAGE_COMMITMENT.end;

const CIPHERTEXT: Range<usize> = 0..EncapsulationKey1024::CIPHERTEXT_SIZE;
const RECIPIENT_COMMITMENT: Range<usize> = CIPHERTEXT.end..CIPHERTEXT.end + 64;
const WRAPPED_SECRET: Range<usize> = RECIPIENT_COMMITMENT.end..RECIPIENT_COMMITMENT.end + 32;
const WRAP_TAG: Range<usize> = WRAPPED_SECRET.end..WRAPPED_SECRET.end + AesGcm::TAG_SIZE;
const BLOCK: usize = WRAP_TAG.end;
const TRAILER: usize = SIGNATURE_SIZE + AesGcm::TAG_SIZE;

const MESSAGE: &[u8] = b"actual-trash-v1 message";
const RECIPIENT: &[u8] = b"actual-trash-v1 recipient";
const CONTEXT: &[u8] = b"actual-trash-v1 signcryption";
const NONCE: &[u8; 12] = &[0; 12];

const fn header_len(count: usize) -> usize {
    FIXED + count * BLOCK
}

/// The authenticated sender and the first matching recipient in wire order.
#[derive(Debug, PartialEq, Eq)]
pub struct Identities {
    /// The first acceptable sender that matched the message commitment.
    pub sender: PublicKey,
    /// The first matching recipient in the message's block order.
    pub recipient: PublicKey,
}

type RecipientInfo = [u8; RECIPIENT.len() + 64];

fn recipient_info(pk_hash: &[u8; 64]) -> RecipientInfo {
    let mut info = [0; RECIPIENT.len() + 64];
    info[..RECIPIENT.len()].copy_from_slice(RECIPIENT);
    info[RECIPIENT.len()..].copy_from_slice(pk_hash);
    info
}

// HKDF output rcm ‖ w (§5.1).
struct RecipientKeys {
    commitment: Zeroizing<[u8; 64]>,
    wrapping_key: Zeroizing<[u8; 32]>,
}

impl RecipientKeys {
    fn derive(ss: &[u8; 32], info: &RecipientInfo) -> Self {
        let mut material = Zeroizing::new([0; 96]);
        Hkdf::<Sha512>::new(None, ss)
            .expand(info, &mut *material)
            .unwrap();
        Self {
            commitment: Zeroizing::new(material[..64].try_into().unwrap()),
            wrapping_key: Zeroizing::new(material[64..].try_into().unwrap()),
        }
    }
}

// HKDF output cm ‖ k ‖ a (§5.1).
struct MessageKeys {
    commitment: [u8; 64],
    payload_key: Zeroizing<[u8; 32]>,
    trailer_key: Zeroizing<[u8; 32]>,
}

impl MessageKeys {
    fn derive(z: &[u8; 32], sender_hash: &[u8; 64]) -> Self {
        Self::expand(&Hkdf::new(None, z), sender_hash)
    }

    fn expand(hkdf: &Hkdf<Sha512>, sender_hash: &[u8; 64]) -> Self {
        let mut info = [0; MESSAGE.len() + 64];
        info[..MESSAGE.len()].copy_from_slice(MESSAGE);
        info[MESSAGE.len()..].copy_from_slice(sender_hash);
        let mut material = Zeroizing::new([0; 128]);
        hkdf.expand(&info, &mut *material).unwrap();
        Self {
            commitment: material[..64].try_into().unwrap(),
            payload_key: Zeroizing::new(material[64..96].try_into().unwrap()),
            trailer_key: Zeroizing::new(material[96..].try_into().unwrap()),
        }
    }
}

fn wrap_aad(cm: &[u8], rcm: &[u8]) -> [u8; 128] {
    let mut aad = [0; 128];
    aad[..64].copy_from_slice(cm);
    aad[64..].copy_from_slice(rcm);
    aad
}

fn shuffled(recipients: &[PublicKey]) -> Result<Vec<&PublicKey>, Error> {
    if !(1..=MAX_RECIPIENTS).contains(&recipients.len()) {
        return Err(Error::InvalidRecipients);
    }
    let mut keys: Vec<_> = recipients.iter().collect();
    keys.sort_unstable_by_key(|pk| (pk.ek().as_bytes(), pk.vk().as_bytes()));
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

fn write_block(
    block: &mut [u8],
    cm: &[u8],
    keys: &RecipientKeys,
    z: &[u8; 32],
    ct: &[u8; EncapsulationKey1024::CIPHERTEXT_SIZE],
) -> Result<(), Error> {
    let aad = wrap_aad(cm, &*keys.commitment);
    let mut wrapped = Zeroizing::new(*z);
    let tag = AesGcm::new(&*keys.wrapping_key)
        .unwrap()
        .encrypt_in_place(NONCE, &aad, &mut *wrapped)
        .map_err(|_| Error::Cryptography)?;
    block[CIPHERTEXT].copy_from_slice(ct);
    block[RECIPIENT_COMMITMENT].copy_from_slice(&*keys.commitment);
    block[WRAPPED_SECRET].copy_from_slice(&*wrapped);
    block[WRAP_TAG].copy_from_slice(&tag);
    Ok(())
}

fn prepare_header(
    sender: &SecretKey,
    recipients: &[PublicKey],
) -> Result<(Vec<u8>, MessageKeys), Error> {
    let recipients = shuffled(recipients)?;
    let mut z = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *z).map_err(|_| Error::Randomness)?;
    let keys = MessageKeys::derive(&z, sender.public_key_hash());
    let mut header = vec![0; header_len(recipients.len())];
    header[0] = VERSION;
    header[COUNT].copy_from_slice(&(recipients.len() as u16).to_be_bytes());
    header[MESSAGE_COMMITMENT].copy_from_slice(&keys.commitment);

    // Assign slots in shuffled order. Splitting below 16 recipients costs
    // more than it saves, and a single worker never needs to split.
    let min_blocks = if rayon::current_num_threads() == 1 {
        recipients.len()
    } else {
        8
    };
    header[FIXED..]
        .par_chunks_exact_mut(BLOCK)
        .zip_eq(recipients)
        .with_min_len(min_blocks)
        .try_for_each(|(block, recipient)| {
            let (ss, ct) = recipient.ek().encapsulate().map_err(|e| match e {
                MlKemError::Randomness => Error::Randomness,
                _ => Error::Cryptography,
            })?;
            let wrapping =
                RecipientKeys::derive(&Zeroizing::new(ss), &recipient_info(recipient.hash()));
            write_block(block, &keys.commitment, &wrapping, &z, &ct)
        })?;
    Ok((header, keys))
}

/// Encrypt in one pass. Discard partial output if any step fails.
///
/// # Errors
/// Returns [`Error::InvalidRecipients`] unless there are 1 to [`MAX_RECIPIENTS`]
/// distinct recipients, or [`Error::InvalidLength`] if the body exceeds [`MAX_PAYLOAD_LEN`] bytes.
/// Read, write, and flush failures return [`Error::Io`]. Key generation,
/// encryption, or signing can return [`Error::Randomness`] or [`Error::Cryptography`].
pub fn encrypt(
    sender: &SecretKey,
    recipients: &[PublicKey],
    body: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let (header, keys) = prepare_header(sender, recipients)?;
    output.write_all(&header)?;
    let dem = Dem::new(&keys.payload_key);
    // One excess byte is enough for the DEM to reject an oversized body.
    let body = body.take(MAX_PAYLOAD_LEN + 1);
    let d = transcript(&header, body, Some(&dem), &mut output)?;
    let mut sig = Zeroizing::new(sender.sign_digest(&d, CONTEXT)?);
    let tag = AesGcm::new(&*keys.trailer_key)
        .unwrap()
        .encrypt_in_place(NONCE, &d, &mut *sig)
        .map_err(|_| Error::Cryptography)?;
    output.write_all(&*sig)?;
    output.write_all(&tag)?;
    output.flush()?;
    Ok(())
}

fn read_header(input: &mut impl Read) -> Result<Vec<u8>, Error> {
    let mut prefix = [0; COUNT.end];
    input.read_exact(&mut prefix)?;
    let count = u16::from_be_bytes(prefix[COUNT].try_into().unwrap()) as usize;
    if prefix[0] != VERSION || !(1..=MAX_RECIPIENTS).contains(&count) {
        return Err(Error::InvalidMessage);
    }
    let mut header = vec![0; header_len(count)];
    header[..prefix.len()].copy_from_slice(&prefix);
    input.read_exact(&mut header[prefix.len()..])?;
    Ok(header)
}

fn unwrap_secret(
    block: &[u8; BLOCK],
    cm: &[u8],
    receiver: &SecretKey,
    info: &RecipientInfo,
) -> Result<Option<Zeroizing<[u8; 32]>>, Error> {
    let ct = block[CIPHERTEXT].try_into().unwrap();
    let rcm = &block[RECIPIENT_COMMITMENT];
    let ss = Zeroizing::new(
        receiver
            .dk()
            .decapsulate(ct)
            .map_err(|_| Error::InvalidMessage)?,
    );
    let keys = RecipientKeys::derive(&ss, info);
    if !bool::from(keys.commitment.ct_eq(rcm)) {
        return Ok(None);
    }
    let mut z = Zeroizing::new([0; 32]);
    z.copy_from_slice(&block[WRAPPED_SECRET]);
    if AesGcm::new(&*keys.wrapping_key)
        .unwrap()
        .decrypt_in_place(
            NONCE,
            &wrap_aad(cm, rcm),
            &mut *z,
            block[WRAP_TAG].try_into().unwrap(),
        )
        .is_err()
    {
        return Ok(None);
    }
    Ok(Some(z))
}

fn match_sender(
    z: &[u8; 32],
    cm: &[u8],
    senders: &[PublicKey],
) -> Option<(PublicKey, MessageKeys)> {
    let hkdf = Hkdf::new(None, z);
    for sender in senders {
        let keys = MessageKeys::expand(&hkdf, sender.hash());
        if bool::from(keys.commitment.ct_eq(cm)) {
            return Some((sender.clone(), keys));
        }
    }
    None
}

fn find_match(
    header: &[u8],
    identities: &[SecretKey],
    senders: &[PublicKey],
) -> Result<(Identities, MessageKeys), Error> {
    let cm = &header[MESSAGE_COMMITMENT];
    let receivers: Vec<_> = identities
        .iter()
        .map(|key| (key, recipient_info(key.public_key_hash())))
        .collect();
    for block in header[FIXED..].as_chunks::<BLOCK>().0 {
        for (receiver, info) in &receivers {
            let Some(z) = unwrap_secret(block, cm, receiver, info)? else {
                continue;
            };
            if let Some((sender, keys)) = match_sender(&z, cm, senders) {
                let recipient = receiver.public_key();
                return Ok((Identities { sender, recipient }, keys));
            }
        }
    }
    Err(Error::InvalidMessage)
}

struct Authenticated {
    identities: Identities,
    start: u64,
    length: u64,
    payload_key: Zeroizing<[u8; 32]>,
}

fn authenticate_message(
    identities: &[SecretKey],
    senders: &[PublicKey],
    input: &mut (impl Read + Seek),
) -> Result<Authenticated, Error> {
    // Treat truncation during authentication like any other message rejection.
    match authenticate_inner(identities, senders, input) {
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => Err(Error::InvalidMessage),
        result => result,
    }
}

fn authenticate_inner(
    identities: &[SecretKey],
    senders: &[PublicKey],
    input: &mut (impl Read + Seek),
) -> Result<Authenticated, Error> {
    if identities.is_empty() || senders.is_empty() {
        return Err(Error::InvalidMessage);
    }
    let header = read_header(input)?;
    let start = input.stream_position()?;
    let end = input.seek(SeekFrom::End(0))?;
    let length = end
        .checked_sub(start)
        .and_then(|n| n.checked_sub(TRAILER as u64))
        .filter(|&n| n <= MAX_PAYLOAD_LEN)
        .ok_or(Error::InvalidMessage)?;
    let (identities, keys) = find_match(&header, identities, senders)?;

    input.seek(SeekFrom::Start(start))?;
    let mut ciphertext = input.take(length);
    let d = digest(&header, &mut ciphertext)?;
    if ciphertext.limit() != 0 {
        return Err(Error::InvalidMessage);
    }
    let mut trailer = Zeroizing::new([0; TRAILER]);
    input.read_exact(&mut *trailer)?;
    let (sig, tag) = trailer.split_at_mut(SIGNATURE_SIZE);
    AesGcm::new(&*keys.trailer_key)
        .unwrap()
        .decrypt_in_place(NONCE, &d, sig, (&*tag).try_into().unwrap())
        .map_err(|_| Error::InvalidMessage)?;
    identities
        .sender
        .vk()
        .verify(&d, CONTEXT, (&*sig).try_into().unwrap())
        .map_err(|_| Error::InvalidMessage)?;

    Ok(Authenticated {
        identities,
        start,
        length,
        payload_key: keys.payload_key,
    })
}

/// Information returned by [`authenticate`] after verifying the entire message.
#[derive(Debug, PartialEq, Eq)]
pub struct Authentication {
    /// The sender and recipient selected as in [`decrypt`].
    pub identities: Identities,
    /// Size of the plaintext in bytes.
    pub payload_len: u64,
}

/// Authenticate from the current position to EOF without decrypting the payload.
///
/// Keep the input stable throughout the call. On success the reader is at EOF
/// and the result contains the matched identities and payload length in bytes.
///
/// # Errors
/// Returns [`Error::InvalidMessage`] on rejection as in [`decrypt`], or
/// [`Error::Io`] on other read or seek failures.
pub fn authenticate(
    identities: &[SecretKey],
    senders: &[PublicKey],
    mut input: impl Read + Seek,
) -> Result<Authentication, Error> {
    let message = authenticate_message(identities, senders, &mut input)?;
    Ok(Authentication {
        identities: message.identities,
        payload_len: message.length,
    })
}

/// A seekable plaintext view returned by [`decrypt_reader`].
///
/// Positions are relative to the start of the payload. Reads decrypt and
/// cache one 1 MiB segment at a time. [`BufRead::fill_buf`] borrows the unread
/// part of the current segment. Keep the ciphertext unchanged for the
/// reader's entire lifetime. Changes after authentication can produce
/// unauthenticated plaintext without an error.
pub struct DecryptReader<R> {
    input: R,
    dem: Dem,
    start: u64,
    length: u64,
    position: u64,
    cached: Option<u64>,
    buffer: Zeroizing<Vec<u8>>,
}

/// Authenticate the entire message from the current position to EOF, then
/// return the matched identities and a reader at plaintext offset zero.
///
/// The input must remain stable until the reader is dropped. For sequential
/// decryption, [`decrypt`] processes multiple segments in parallel.
///
/// # Errors
/// Returns [`Error::InvalidMessage`] on rejection as in [`decrypt`], or
/// [`Error::Io`] on other read or seek failures.
pub fn decrypt_reader<R: Read + Seek>(
    identities: &[SecretKey],
    senders: &[PublicKey],
    mut input: R,
) -> Result<(Identities, DecryptReader<R>), Error> {
    let message = authenticate_message(identities, senders, &mut input)?;
    let reader = DecryptReader {
        input,
        dem: Dem::new(&message.payload_key),
        start: message.start,
        length: message.length,
        position: 0,
        cached: None,
        buffer: Zeroizing::new(vec![0; message.length.min(SEGMENT_SIZE as u64) as usize]),
    };
    Ok((message.identities, reader))
}

impl<R> DecryptReader<R> {
    /// Total authenticated plaintext length in bytes, independent of the current position.
    pub fn payload_len(&self) -> u64 {
        self.length
    }

    /// Return the ciphertext reader without seeking it.
    ///
    /// After authentication it is at EOF. Each successful segment load leaves
    /// it immediately after that ciphertext segment. Seeking in plaintext or
    /// reading cached bytes does not move it. After an I/O failure its position
    /// is unspecified.
    pub fn into_inner(self) -> R {
        self.input
    }
}

impl<R: Read + Seek> Read for DecryptReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.fill_buf()?.read(buf)?;
        self.consume(n);
        Ok(n)
    }
}

impl<R: Read + Seek> BufRead for DecryptReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.position >= self.length {
            return Ok(&[]);
        }
        let index = self.position / SEGMENT_SIZE as u64;
        let base = index * SEGMENT_SIZE as u64;
        let len = (self.length - base).min(SEGMENT_SIZE as u64) as usize;
        if self.cached != Some(index) {
            // A successful load leaves the input at the next segment. Invalidate
            // the cache before either a seek or a read can fail.
            let previous = self.cached.take();
            if !previous.is_some_and(|i| i + 1 == index) {
                self.input.seek(SeekFrom::Start(self.start + base))?;
            }
            self.input.read_exact(&mut self.buffer[..len])?;
            self.dem
                .apply_segment(index, &mut self.buffer[..len])
                .map_err(io::Error::other)?;
            self.cached = Some(index);
        }
        let offset = (self.position - base) as usize;
        Ok(&self.buffer[offset..len])
    }

    fn consume(&mut self, amt: usize) {
        self.position = self.position.saturating_add(amt as u64);
    }
}

impl<R: Read + Seek> Seek for DecryptReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.position = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.position.checked_add_signed(n),
            SeekFrom::End(n) => self.length.checked_add_signed(n),
        }
        .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.position)
    }
}

/// Authenticate and decrypt from the current position to EOF.
///
/// The caller must ensure the input stays unchanged for the entire operation.
/// The second pass decrypts the ciphertext without checking it again, so
/// concurrent changes can produce unauthenticated plaintext even on success.
/// On success the reader is at EOF. Discard partial output on error.
///
/// # Errors
/// Returns [`Error::InvalidMessage`] for malformed or truncated messages,
/// empty key lists, missing matches, or failed authentication. Other read,
/// seek, write, and flush failures return [`Error::Io`].
pub fn decrypt(
    identities: &[SecretKey],
    senders: &[PublicKey],
    mut input: impl Read + Seek,
    mut output: impl Write,
) -> Result<Identities, Error> {
    let message = authenticate_message(identities, senders, &mut input)?;
    input.seek(SeekFrom::Start(message.start))?;
    let length = message.length;
    let dem = Dem::new(&message.payload_key);
    let n = batches(input.by_ref().take(length), |base, bytes| {
        bytes
            .par_chunks_mut(SEGMENT_SIZE)
            .enumerate()
            .try_for_each(|(i, segment)| dem.apply_segment(base + i as u64, segment))?;
        output.write_all(bytes)?;
        Ok(())
    })?;
    if n != length {
        return Err(Error::InvalidMessage);
    }
    input.seek(SeekFrom::Current(TRAILER as i64))?;
    output.flush()?;
    Ok(message.identities)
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
            let message = MessageKeys::derive(&z, sender.hash());
            // Construct the blocks in the generated order, bypassing encrypt's shuffle.
            let mut header = vec![1, 0, wire.len() as u8];
            header.extend_from_slice(&message.commitment);
            for &id in &wire {
                let pk = key(id).public_key();
                let (ss, ct) = pk.ek().encapsulate_internal(&[id; 32]).unwrap();
                let wrapping = RecipientKeys::derive(&ss, &recipient_info(pk.hash()));
                let mut block = [0; BLOCK];
                write_block(&mut block, &message.commitment, &wrapping, &z, &ct).unwrap();
                header.extend_from_slice(&block);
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
    fn sequential_segments_skip_seeks_until_an_io_failure() {
        struct Input {
            data: io::Cursor<Vec<u8>>,
            seeks: usize,
            fail_seek: bool,
        }

        impl Read for Input {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.data.read(buf)
            }
        }

        impl Seek for Input {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.seeks += 1;
                if std::mem::take(&mut self.fail_seek) {
                    self.data.set_position(0);
                    return Err(io::Error::other("seek failed"));
                }
                self.data.seek(pos)
            }
        }

        let keys = [SecretKey::generate().unwrap()];
        let public = [keys[0].public_key()];
        let body = io::repeat(7).take((2 * SEGMENT_SIZE + 1) as u64);
        let mut msg = Vec::new();
        encrypt(&keys[0], &public, body, &mut msg).unwrap();
        let input = Input {
            data: io::Cursor::new(msg),
            seeks: 0,
            fail_seek: false,
        };
        let (_, mut reader) = decrypt_reader(&keys, &public, input).unwrap();
        let before = reader.input.seeks;
        assert_eq!(reader.fill_buf().unwrap().len(), SEGMENT_SIZE);
        reader.consume(SEGMENT_SIZE);
        assert_eq!(reader.fill_buf().unwrap().len(), SEGMENT_SIZE);
        assert_eq!(reader.input.seeks, before + 1);

        reader.rewind().unwrap();
        reader.input.fail_seek = true;
        assert!(reader.fill_buf().is_err());
        reader.seek(SeekFrom::End(-1)).unwrap();
        assert_eq!(reader.fill_buf().unwrap(), &[7]);
        assert_eq!(reader.input.seeks, before + 3);
    }

    #[test]
    fn recipient_equality_uses_both_keys() {
        let a = SecretKey::from_seed(&[1; 32]).unwrap().public_key();
        let b = SecretKey::from_seed(&[2; 32]).unwrap();
        let mixed = PublicKey::signed(a.ek().clone(), b.sk()).unwrap();
        let mut recipients = vec![a, mixed, b.public_key()];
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
        let mut message = vector.bytes::<{ header_len(2) }>("header").to_vec();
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
        let ctx = [b"actual-trash-v1 detached-sig".as_slice(), pk.hash()].concat();
        pk.vk().verify(&d, &ctx, &sig).unwrap();
        reject(&[receiver], &[pk], &message);
    }

    fn reject(keys: &[SecretKey], senders: &[PublicKey], msg: &[u8]) {
        let mut out = Vec::new();
        let result = decrypt(keys, senders, io::Cursor::new(msg), &mut out);
        assert!(matches!(result, Err(Error::InvalidMessage)));
        assert!(out.is_empty());
    }

    #[test]
    fn signcryption_vectors() {
        for v in ENCRYPTION {
            let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
            let z = v.bytes("z");
            let keys = MessageKeys::derive(&z, sender.public_key_hash());
            assert_eq!(keys.commitment, v.bytes("cm"));
            assert_eq!(*keys.payload_key, v.bytes("k"));
            assert_eq!(*keys.trailer_key, v.bytes("a"));
            let mut header = vec![1, 0, 2];
            header.extend_from_slice(&keys.commitment);
            let mut identities = Vec::new();
            for i in 0..2 {
                let receiver = SecretKey::from_seed(&v.bytes(&format!("recipient_{i}"))).unwrap();
                let pk = receiver.public_key();
                let (ss, ct) = pk
                    .ek()
                    .encapsulate_internal(&v.bytes(&format!("m_{i}")))
                    .unwrap();
                assert_eq!(ss, v.bytes(&format!("ss_{i}")));
                let wrapping = RecipientKeys::derive(&ss, &recipient_info(pk.hash()));
                assert_eq!(*wrapping.commitment, v.bytes(&format!("rcm_{i}")));
                assert_eq!(*wrapping.wrapping_key, v.bytes(&format!("w_{i}")));
                let mut block = [0; BLOCK];
                write_block(&mut block, &keys.commitment, &wrapping, &z, &ct).unwrap();
                assert_eq!(
                    block[WRAPPED_SECRET.start..],
                    v.bytes::<48>(&format!("wrapped_{i}"))
                );
                header.extend_from_slice(&block);
                identities.push(receiver);
            }
            assert_eq!(header, v.bytes::<{ header_len(2) }>("header"));
            let file = v.file();
            let dem = Dem::new(&keys.payload_key);
            let mut ciphertext = Vec::new();
            let d = transcript(&header, file.as_slice(), Some(&dem), &mut ciphertext).unwrap();
            assert_eq!(ciphertext.len(), file.len());
            for (i, part) in ciphertext.chunks(SEGMENT_SIZE).enumerate() {
                assert_eq!(crate::digest::leaf(part), v.bytes(&format!("h_{i}")));
                assert_eq!(*dem.segment_key(i as u64), v.bytes(&format!("k_{i}")));
            }
            assert_eq!(Sha512::digest(&ciphertext), v.bytes("ciphertext_sha512"));
            assert_eq!(d, v.bytes("d"));
            let mut sig = v.sign(&sender, CONTEXT);
            assert_eq!(sig, v.bytes("signature"));
            let tag = AesGcm::new(&*keys.trailer_key)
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
            let result =
                decrypt(&identities, &senders, io::Cursor::new(&msg), &mut output).unwrap();
            assert_eq!(result.sender, senders[1]);
            assert_eq!(result.recipient, identities[1].public_key());
            assert_eq!(output, file);

            output.clear();
            let result = decrypt(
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
