//! V2 message header and signed manifest (§§5.2, 5.4, 6).
use std::io::{self, Read, Seek, SeekFrom, Write};

use verified_garbage::{aead::aes_gcm::AesGcm, hashes::sha512::Sha512, kdf::hkdf::Hkdf};
use zeroize::Zeroizing;

use crate::{
    Error, Identities, MAX_RECIPIENTS, PublicKey, SIGNATURE_SIZE, SecretKey,
    dem::Dem,
    keys::hkdf_expand,
    layout::{Body, NODE_SIZE, PREFIX, SLOT, header_len},
    signcryption::read_exact,
    tree,
};

mod slots;

const MESSAGE: &[u8] = b"actual-trash-v2 message";
const CONTEXT: &[u8] = b"actual-trash-v2 signcryption";
const NONCE: &[u8; 12] = &[0; 12];
const METADATA: usize = 8 + 8 + 2;
const MANIFEST: usize = METADATA + SIGNATURE_SIZE + AesGcm::TAG_SIZE;
const _: () = assert!(64 + MANIFEST == PREFIX);

struct MessageKeys {
    cm: [u8; 64],
    stream: Zeroizing<[u8; 32]>,
    manifest: Zeroizing<[u8; 32]>,
}

impl MessageKeys {
    fn derive(hkdf: &Hkdf<Sha512>, sender: &PublicKey) -> Self {
        let mut info = [0; MESSAGE.len() + 64];
        info[..MESSAGE.len()].copy_from_slice(MESSAGE);
        info[MESSAGE.len()..].copy_from_slice(sender.hash());
        let material = hkdf_expand::<128>(hkdf, &info);
        Self {
            cm: material[..64].try_into().unwrap(),
            stream: Zeroizing::new(material[64..96].try_into().unwrap()),
            manifest: Zeroizing::new(material[96..].try_into().unwrap()),
        }
    }
}

// Both the wrapped secret and the manifest end with a 16-byte tag.
fn seal(key: &[u8; 32], aad: &[u8], bytes: &mut [u8]) {
    let (data, tag) = bytes.split_at_mut(bytes.len() - AesGcm::TAG_SIZE);
    let value = AesGcm::new(key)
        .unwrap()
        .encrypt_in_place(NONCE, aad, data)
        .unwrap();
    tag.copy_from_slice(&value);
}

fn open<'a>(key: &[u8; 32], aad: &[u8], bytes: &'a mut [u8]) -> Result<&'a [u8], Error> {
    let (data, tag) = bytes.split_at_mut(bytes.len() - AesGcm::TAG_SIZE);
    AesGcm::new(key)
        .unwrap()
        .decrypt_in_place(NONCE, aad, data, (&*tag).try_into().unwrap())
        .map_err(|_| Error::InvalidMessage)?;
    Ok(data)
}

fn digest(
    cm: &[u8; 64],
    region: &[u8; 64],
    metadata: &[u8; METADATA],
    root: &[u8; 64],
) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(b"actual-trash-v2 manifest");
    h.update(cm);
    h.update(region);
    h.update(metadata);
    h.update(root);
    h.finalize()
}

fn metadata(total: u64, length: u64, slots: usize) -> [u8; METADATA] {
    let mut bytes = [0; METADATA];
    bytes[..8].copy_from_slice(&total.to_be_bytes());
    bytes[8..16].copy_from_slice(&length.to_be_bytes());
    bytes[16..].copy_from_slice(&(slots as u16).to_be_bytes());
    bytes
}

fn manifest(
    keys: &MessageKeys,
    metadata: &[u8; METADATA],
    signature: &[u8; SIGNATURE_SIZE],
) -> [u8; MANIFEST] {
    let mut bytes = [0; MANIFEST];
    bytes[..METADATA].copy_from_slice(metadata);
    bytes[METADATA..METADATA + SIGNATURE_SIZE].copy_from_slice(signature);
    seal(&keys.manifest, &keys.cm, &mut bytes);
    bytes
}

/// A single-use reservation for the manifest. The signer and capacity are
/// fixed before any plaintext is read.
pub(crate) struct Pending<'a> {
    base: u64,
    sender: &'a SecretKey,
    keys: MessageKeys,
    slots: usize,
    region: [u8; 64],
}

pub(crate) fn write<'a>(
    output: &mut (impl Write + Seek),
    sender: &'a SecretKey,
    recipients: &[PublicKey],
    slots: usize,
) -> Result<Pending<'a>, Error> {
    let header = header_len(slots)?;
    let assignment = slots::assign(recipients, slots)?;
    let base = output.stream_position()?;
    base.checked_add(header).ok_or(Error::InvalidLength)?;
    let mut z = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *z).map_err(|_| Error::Randomness)?;
    let keys = MessageKeys::derive(&Hkdf::new(None, &*z), sender.as_ref());
    output.write_all(&keys.cm)?;
    output.seek(SeekFrom::Start(base + PREFIX as u64))?;
    let mut region = Sha512::default();
    for recipient in assignment {
        let slot = slots::generate(recipient, &keys.cm, &z)?;
        output.write_all(&slot)?;
        region.update(&slot);
    }
    Ok(Pending {
        base,
        sender,
        keys,
        slots,
        region: region.finalize(),
    })
}

impl Pending<'_> {
    pub(crate) fn dem(&self) -> Dem {
        Dem::new(&self.keys.stream)
    }

    /// Append the selected padding and complete the header after the tree.
    pub(crate) fn finish(
        self,
        output: &mut (impl Write + Seek),
        length: u64,
        root: &[u8; 64],
        padded_len: impl FnOnce(u64) -> u64,
    ) -> Result<(), Error> {
        let body = Body::new(length)?;
        let minimum = header_len(self.slots)? + body.len();
        let total = padded_len(minimum);
        let padding = body.padding_len(self.slots, total)?;
        let end = self.base.checked_add(total).ok_or(Error::InvalidLength)?;
        if output.stream_position()? != end - padding {
            return Err(Error::InvalidLength);
        }
        if padding != 0 {
            tree::write_padding(output, &self.dem(), padding)?;
        }
        let metadata = metadata(total, length, self.slots);
        let d = digest(&self.keys.cm, &self.region, &metadata, root);
        let signature = Zeroizing::new(self.sender.sign_digest(&d, CONTEXT)?);
        let sealed = manifest(&self.keys, &metadata, &signature);
        output.seek(SeekFrom::Start(self.base + 64))?;
        output.write_all(&sealed)?;
        output.seek(SeekFrom::Start(end))?;
        output.flush()?;
        Ok(())
    }
}

/// Only returned after sender verification. Prefix the remaining input with
/// retained.as_slice() for sequential traversal.
pub(crate) struct Opened {
    pub(crate) identities: Identities,
    pub(crate) total: u64,
    pub(crate) body: Body,
    pub(crate) padding: u64,
    pub(crate) slots: usize,
    pub(crate) dem: Dem,
    pub(crate) root: [u8; 64],
    pub(crate) retained: Vec<u8>,
}

pub(crate) fn read(
    input: &mut impl Read,
    receivers: &[SecretKey],
    senders: &[PublicKey],
) -> Result<Opened, Error> {
    let mut reached_eof = false;
    let result = read_inner(
        |bytes| {
            let result = read_exact(input, bytes);
            reached_eof = matches!(result, Err(Error::InvalidMessage));
            result
        },
        receivers,
        senders,
    );
    // Only the supplied frame boundary is trusted before verification.
    if !reached_eof && matches!(result, Err(Error::InvalidMessage)) {
        io::copy(input, &mut io::sink())?;
    }
    result
}

fn read_inner(
    mut read: impl FnMut(&mut [u8]) -> Result<(), Error>,
    receivers: &[SecretKey],
    senders: &[PublicKey],
) -> Result<Opened, Error> {
    if receivers.is_empty() || senders.is_empty() {
        return Err(Error::InvalidMessage);
    }
    let mut cm = [0; 64];
    let mut sealed = Zeroizing::new([0; MANIFEST]);
    read(&mut cm)?;
    read(&mut *sealed)?;

    // Read one entire slot at a time. The first match ends discovery even
    // if opening its manifest or verifying the signature subsequently fails.
    let mut slot = [0; SLOT];
    let mut region = Sha512::default();
    let mut count = 0;
    let (identities, keys) = loop {
        if count == MAX_RECIPIENTS {
            return Err(Error::InvalidMessage);
        }
        read(&mut slot)?;
        region.update(&slot);
        count += 1;
        if let Some(matched) = slots::find(&slot, &cm, receivers, senders)? {
            break matched;
        }
    };
    let plain = open(&keys.manifest, &cm, &mut *sealed)?;
    let (metadata, signature) = plain.split_first_chunk::<METADATA>().unwrap();
    let total = u64::from_be_bytes(metadata[..8].try_into().unwrap());
    let length = u64::from_be_bytes(metadata[8..16].try_into().unwrap());
    let slots = usize::from(u16::from_be_bytes(metadata[16..].try_into().unwrap()));
    if count > slots {
        return Err(Error::InvalidMessage);
    }
    let body = Body::new(length).map_err(|_| Error::InvalidMessage)?;
    let padding = body
        .padding_len(slots, total)
        .map_err(|_| Error::InvalidMessage)?;
    for _ in count..slots {
        read(&mut slot)?;
        region.update(&slot);
    }
    let mut retained = Vec::new();
    let root = if length == 0 {
        tree::empty()
    } else {
        let mut node = [0; NODE_SIZE];
        read(&mut node)?;
        retained.extend_from_slice(&node);
        tree::node_hash(&node)
    };
    let d = digest(&cm, &region.finalize(), metadata, &root);
    identities
        .sender
        .vk()
        .verify(&d, CONTEXT, signature.try_into().unwrap())
        .map_err(|_| Error::InvalidMessage)?;
    Ok(Opened {
        identities,
        total,
        body,
        padding,
        slots,
        dem: Dem::new(&keys.stream),
        root,
        retained,
    })
}

#[cfg(test)]
mod tests;
