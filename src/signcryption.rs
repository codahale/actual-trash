//! V2 message operations (§6).
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};

use zeroize::Zeroizing;

use crate::{
    Error, PublicKey, SEGMENT_SIZE, SecretKey,
    dem::Dem,
    header,
    layout::{Body, header_len},
    tree::{self, Tree},
};

/// The public keys that matched the sender and recipient of a message.
#[derive(Debug, PartialEq, Eq)]
pub struct Identities {
    /// The first matching public key in your list of trusted senders.
    pub sender: PublicKey,
    /// The public key corresponding to the secret key that opened the message.
    /// If several of your keys match, you get the first one in the message,
    /// regardless of the order in which you supplied them.
    pub recipient: PublicKey,
}

/// Sign a file and encrypt it once for all recipients, without padding.
///
/// Supply each recipient's public key once. Include the sender's public
/// key if the sender also needs to decrypt the file. Recipients can tell
/// how many keys you included. Use [`encrypt_with_padding`] to disguise
/// that count or pad the encrypted file.
///
/// This function reads `body` once, even from a pipe of unknown length.
/// It seeks back in `output` to finish the signature and Merkle tree.
/// Use a new file or truncate it at the final cursor position on success.
/// Discard the output on error.
///
/// # Errors
/// Returns [`Error::InvalidRecipients`] for an empty list, duplicate keys
/// or more than [`crate::MAX_RECIPIENTS`] recipients. See [`encrypt_with_padding`]
/// for size limits and other errors.
pub fn encrypt(
    sender: &SecretKey,
    recipients: &[PublicKey],
    body: impl Read,
    output: impl Write + Seek,
) -> Result<(), Error> {
    encrypt_with_padding(sender, recipients, recipients.len(), |n| n, body, output)
}

/// Sign and encrypt a file with optional padding for the recipient count and file size.
///
/// Supply only the real recipients' public keys. Set `padded_recipient_count`
/// to the total number of real and dummy recipients. The library adds dummy
/// recipients to reach that total. Pass `recipients.len()` to omit them.
///
/// After reading all of `body`, the library calls `padded_len` with the
/// encrypted size in bytes, including any dummy recipients. Return the
/// desired total size, including padding. Use `|bytes| bytes` to leave the
/// size unchanged. The input and output requirements are the same as for
/// [`encrypt`].
///
/// # Examples
///
/// Alice sends a file to Bob and pads the recipient count to four. Bob
/// can tell there are at most four real recipients. Alice also rounds
/// the encrypted file size up to a power of two.
///
/// ```
/// use actual_trash::{SecretKey, encrypt_with_padding};
/// use std::io::Cursor;
///
/// let alice = SecretKey::generate()?;
/// let bob = SecretKey::generate()?;
/// let mut message = Cursor::new(Vec::new());
/// encrypt_with_padding(
///     &alice,
///     &[bob.public_key()],
///     4,
///     |bytes| bytes.next_power_of_two(),
///     b"Hello, Bob.".as_slice(),
///     &mut message,
/// )?;
/// assert!(message.get_ref().len().is_power_of_two());
/// # Ok::<(), actual_trash::Error>(())
/// ```
///
/// # Errors
/// Returns [`Error::InvalidRecipients`] if the list is empty, a key appears
/// twice, or the padded count is below `recipients.len()` or above
/// [`crate::MAX_RECIPIENTS`].
///
/// Returns [`Error::InvalidLength`] if the input exceeds [`crate::MAX_PAYLOAD_LEN`],
/// `padded_len` returns less than its input or more than [`crate::MAX_MESSAGE_LEN`],
/// or the output position overflows. Other failures return [`Error::Io`],
/// [`Error::Randomness`] or [`Error::Cryptography`].
pub fn encrypt_with_padding(
    sender: &SecretKey,
    recipients: &[PublicKey],
    padded_recipient_count: usize,
    padded_len: impl FnOnce(u64) -> u64,
    body: impl Read,
    mut output: impl Write + Seek,
) -> Result<(), Error> {
    let pending = header::write(&mut output, sender, recipients, padded_recipient_count)?;
    let (length, root) = tree::write(body, &mut output, &pending.dem())?;
    pending.finish(&mut output, length, &root, padded_len)
}

/// The result of checking a whole message with [`authenticate`] or [`authenticate_frame`].
#[derive(Debug, PartialEq, Eq)]
pub struct Authentication {
    /// The matching sender and recipient public keys.
    pub identities: Identities,
    /// Size of the original file in bytes, excluding all padding.
    pub payload_len: u64,
}

// Read::read_exact conflates a short message with UnexpectedEof returned by
// the transport. Only an observed end of input is a protocol truncation.
pub(crate) fn read_exact(input: &mut impl Read, bytes: &mut [u8]) -> Result<(), Error> {
    read_at_least(input, bytes, bytes.len()).map(|_| ())
}

// Stop as soon as the minimum is available, even on a pipe. Discovery can
// process any additional bytes returned by the same read without blocking.
pub(crate) fn read_at_least(
    input: &mut impl Read,
    bytes: &mut [u8],
    minimum: usize,
) -> Result<usize, Error> {
    let mut filled = 0;
    while filled < minimum {
        match input.read(&mut bytes[filled..]) {
            Ok(0) => return Err(Error::InvalidMessage),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(filled)
}

fn verify_message(
    identities: &[SecretKey],
    senders: &[PublicKey],
    mut input: impl Read,
    frame_len: Option<u64>,
    output: Option<&mut dyn Write>,
) -> Result<Authentication, Error> {
    let message = header::read(&mut input, identities, senders)?;
    // A bounded reader alone cannot distinguish transport EOF from the
    // declared boundary. Check the signed length before releasing any leaf.
    if frame_len.is_some_and(|len| len != message.total) {
        return Err(Error::InvalidMessage);
    }
    let tree = Tree {
        body: message.body,
        dem: &message.dem,
        root: message.root,
    };
    let mut stream = message.retained.as_slice().chain(input);
    tree.verify(&mut stream, output)?;
    tree::verify_padding(&mut stream, &message.dem, message.padding)?;
    if io::copy(&mut stream.take(1), &mut io::sink())? != 0 {
        return Err(Error::InvalidMessage);
    }
    Ok(Authentication {
        identities: message.identities,
        payload_len: message.body.plaintext_len(),
    })
}

/// Verify an entire encrypted message without decrypting the file contents.
///
/// Supply your secret keys in `identities` and the public keys of senders
/// you trust in `senders`. On success you get the matching public keys
/// and the original file size.
///
/// The input must end immediately after the message. As with [`decrypt`],
/// the function drains the input before reporting a failed sender check.
/// If more messages follow on the same stream, use [`authenticate_frame`].
///
/// # Errors
/// Returns [`Error::InvalidMessage`] if verification fails or the keys
/// don't match, and [`Error::Io`] if reading fails.
pub fn authenticate(
    identities: &[SecretKey],
    senders: &[PublicKey],
    input: impl Read,
) -> Result<Authentication, Error> {
    verify_message(identities, senders, input, None, None)
}

/// Check the next encrypted message in a stream without decrypting the file contents.
///
/// Use the same keys as for [`authenticate`]. Pass the encrypted message
/// size in bytes, including padding, as `frame_len`. The function reads
/// exactly that many bytes on success. On error, it may read fewer.
///
/// # Errors
/// In addition to the errors from [`authenticate`], returns [`Error::InvalidMessage`]
/// if `frame_len` differs from the length the sender signed.
pub fn authenticate_frame(
    identities: &[SecretKey],
    senders: &[PublicKey],
    input: impl Read,
    frame_len: u64,
) -> Result<Authentication, Error> {
    verify_message(
        identities,
        senders,
        input.take(frame_len),
        Some(frame_len),
        None,
    )
}

/// Verify and decrypt one complete message in a single pass.
///
/// Supply your secret keys in `identities` and the public keys of senders
/// you trust in `senders`. On success this returns the matching public keys.
///
/// Each chunk is verified before the function writes it to `output`.
/// Verification can still fail after the last byte of the original file
/// has been written, for example if the padding is corrupt or extra bytes
/// follow the message. If readers must see only complete files, write to
/// a temporary file and rename it on success.
///
/// The input must end immediately after the message. If verification fails
/// before or during the sender's signature check, the function reads and
/// discards the remaining input before returning the error. On a pipe,
/// this may mean waiting for the writer to close it.
///
/// If you know the encrypted message size, use [`decrypt_frame`] to check
/// it. [`Read::take`] limits how much you read but allows an earlier end
/// of input.
///
/// # Errors
/// Returns [`Error::InvalidMessage`] for malformed or truncated messages,
/// empty key lists, missing matches, or failed authentication. Other read,
/// write and flush failures return [`Error::Io`].
pub fn decrypt(
    identities: &[SecretKey],
    senders: &[PublicKey],
    input: impl Read,
    mut output: impl Write,
) -> Result<Identities, Error> {
    let message = verify_message(identities, senders, input, None, Some(&mut output))?;
    output.flush()?;
    Ok(message.identities)
}

/// Verify and decrypt the next message in a stream.
///
/// Use the same keys as for [`decrypt`]. Pass the encrypted message size
/// in bytes, including padding, as `frame_len`. The function reads at most
/// that many bytes and checks the size against the length the sender signed
/// before writing to `output`. On error, some input may remain unread and
/// `output` may contain some or all of the original file.
///
/// # Errors
/// In addition to the errors from [`decrypt`], returns [`Error::InvalidMessage`]
/// if `frame_len` differs from the length the sender signed.
pub fn decrypt_frame(
    identities: &[SecretKey],
    senders: &[PublicKey],
    input: impl Read,
    frame_len: u64,
    mut output: impl Write,
) -> Result<Identities, Error> {
    let message = verify_message(
        identities,
        senders,
        input.take(frame_len),
        Some(frame_len),
        Some(&mut output),
    )?;
    output.flush()?;
    Ok(message.identities)
}

/// A reader that lets you seek through the original file inside an encrypted message.
///
/// Use [`decrypt_reader`] to open the message. You can seek to any byte
/// offset from zero through [`Self::payload_len`], inclusive. Seeking
/// outside that range returns [`io::ErrorKind::InvalidInput`].
///
/// The reader caches one decrypted chunk of up to 1 MiB. Each time it
/// loads a chunk, it verifies the whole chunk against the Merkle root
/// signed by the sender before decrypting it. [`BufRead::fill_buf`] borrows
/// the bytes from the current position to the end of the cached chunk.
pub struct DecryptReader<R> {
    input: R,
    dem: Dem,
    root: [u8; 64],
    start: u64,
    body: Body,
    position: u64,
    cached: Option<u64>,
    buffer: Zeroizing<Vec<u8>>,
}

/// Open an encrypted message so you can read part of the original file.
///
/// Use the same keys as for [`decrypt`]. The message must occupy the rest
/// of `input` from its current position. This function checks the sender's
/// signature and the encrypted message size, then returns the matching
/// public keys and a reader at the start of the original file.
///
/// The reader verifies only the chunks you read. It skips padding even
/// if you read to the end. Use [`authenticate`] or [`decrypt`] to verify
/// the entire message.
///
/// # Examples
///
/// Read three bytes starting at offset seven in the original file.
///
/// ```
/// use actual_trash::{SecretKey, decrypt_reader, encrypt};
/// use std::io::{Cursor, Read, Seek, SeekFrom};
///
/// let alice = SecretKey::generate()?;
/// let bob = SecretKey::generate()?;
/// let mut message = Cursor::new(Vec::new());
/// encrypt(&alice, &[bob.public_key()], b"Hello, Bob.".as_slice(), &mut message)?;
/// message.rewind()?;
///
/// let (_, mut file) = decrypt_reader(&[bob], &[alice.public_key()], message)?;
/// file.seek(SeekFrom::Start(7))?;
/// let mut name = [0; 3];
/// file.read_exact(&mut name)?;
/// assert_eq!(&name, b"Bob");
/// # Ok::<(), actual_trash::Error>(())
/// ```
///
/// # Errors
/// Opening failures return [`Error::InvalidMessage`] or [`Error::Io`].
/// Subsequent reads report authentication failures as [`io::ErrorKind::InvalidData`].
pub fn decrypt_reader<R: Read + Seek>(
    identities: &[SecretKey],
    senders: &[PublicKey],
    mut input: R,
) -> Result<(Identities, DecryptReader<R>), Error> {
    let base = input.stream_position()?;
    let message = header::read(&mut input, identities, senders)?;
    let end = input.seek(SeekFrom::End(0))?;
    if end.checked_sub(base) != Some(message.total) {
        return Err(Error::InvalidMessage);
    }
    let capacity = message.body.plaintext_len().min(SEGMENT_SIZE as u64) as usize;
    let reader = DecryptReader {
        input,
        dem: message.dem,
        root: message.root,
        start: base + header_len(message.padded_recipient_count)?,
        body: message.body,
        position: 0,
        cached: None,
        buffer: Zeroizing::new(vec![0; capacity]),
    };
    Ok((message.identities, reader))
}

impl<R> DecryptReader<R> {
    /// Size of the original file in bytes, as signed by the sender.
    pub fn payload_len(&self) -> u64 {
        self.body.plaintext_len()
    }

    /// Return the underlying encrypted input without changing its position.
    ///
    /// [`decrypt_reader`] initially leaves it at the end of the message.
    /// After loading a chunk it points just past that encrypted chunk.
    /// Seeking within the original file or reading cached bytes leaves
    /// the underlying position unchanged.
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
        if self.position >= self.payload_len() {
            return Ok(&[]);
        }
        let index = self.position / SEGMENT_SIZE as u64;
        let len = self.body.leaf_len(index).unwrap();
        if self.cached != Some(index) {
            // A failed read may have overwritten the previously cached leaf.
            self.cached = None;
            let tree = Tree {
                body: self.body,
                dem: &self.dem,
                root: self.root,
            };
            tree.read_path(&mut self.input, self.start, index, &mut self.buffer[..len])
                .map_err(|err| match err {
                    Error::Io(e) => e,
                    _ => io::Error::new(io::ErrorKind::InvalidData, Error::InvalidMessage),
                })?;
            self.cached = Some(index);
        }
        let offset = (self.position % SEGMENT_SIZE as u64) as usize;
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
            SeekFrom::End(n) => self.payload_len().checked_add_signed(n),
        }
        .filter(|&position| position <= self.payload_len())
        .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reloaded_leaves_are_checked_against_the_original_root() {
        let keys = [SecretKey::generate().unwrap()];
        let recipients = [keys[0].public_key()];
        let mut frame = Cursor::new(Vec::new());
        encrypt(
            &keys[0],
            &recipients,
            io::repeat(7).take(SEGMENT_SIZE as u64 + 1),
            &mut frame,
        )
        .unwrap();
        frame.rewind().unwrap();
        let (_, mut reader) = decrypt_reader(&keys, &recipients, frame).unwrap();
        reader.seek(SeekFrom::End(-1)).unwrap();
        assert_eq!(reader.fill_buf().unwrap(), &[7]);
        *reader.input.get_mut().last_mut().unwrap() ^= 1;
        assert_eq!(reader.fill_buf().unwrap(), &[7]);
        reader.rewind().unwrap();
        assert_eq!(reader.fill_buf().unwrap().len(), SEGMENT_SIZE);
        reader.seek(SeekFrom::End(-1)).unwrap();
        assert_eq!(
            reader.fill_buf().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
