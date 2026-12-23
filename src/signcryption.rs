//! Message operations (§6).
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};

use zeroize::Zeroizing;

use crate::{
    CHUNK_SIZE, Error, MAX_MESSAGE_LEN, PublicKey, SecretKey,
    chunks::{self, SeekableState},
    header,
    layout::{PREFIX, RECIPIENT_ENTRY_SIZE},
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
/// This function reads `body` once and writes the ciphertext once without
/// seeking, so both input and output can be pipes. Discard the output on error.
///
/// # Errors
/// Returns [`Error::InvalidRecipients`] for an empty list, duplicate keys
/// or more than [`crate::MAX_RECIPIENTS`] recipients. See [`encrypt_with_padding`]
/// for size limits and other errors.
pub fn encrypt(
    sender: &SecretKey,
    recipients: &[PublicKey],
    body: impl Read,
    output: impl Write,
) -> Result<(), Error> {
    encrypt_with_padding(sender, recipients, recipients.len(), |n| n, body, output)
}

/// Sign and encrypt a file with optional padding for the recipient count and file size.
///
/// Supply only the real recipients' public keys. Set `padded_recipient_count`
/// to the total number of real and dummy recipients. The library adds dummy
/// recipients to reach that total. Pass `recipients.len()` to omit them.
///
/// At the end of `body`, the library calls `padded_len` with the unpadded
/// message size in bytes (including header, chunk headers and any trailer).
/// Return the desired total size, including padding. Use `|bytes| bytes` to
/// leave the size unchanged. Both input and output can be pipes.
///
/// # Examples
///
/// Alice sends a file to Bob and pads the recipient count to four. Bob
/// can tell there are at most four real recipients. Alice also rounds
/// the encrypted file size up to a power of two.
///
/// ```
/// use actual_trash::{SecretKey, encrypt_with_padding};
///
/// let alice = SecretKey::generate()?;
/// let bob = SecretKey::generate()?;
/// let mut message = Vec::new();
/// encrypt_with_padding(
///     &alice,
///     &[bob.public_key()],
///     4,
///     |bytes| bytes.next_power_of_two(),
///     b"Hello, Bob.".as_slice(),
///     &mut message,
/// )?;
/// assert!(message.len().is_power_of_two());
/// # Ok::<(), actual_trash::Error>(())
/// ```
///
/// # Errors
/// Returns [`Error::InvalidRecipients`] if the list is empty, a key appears
/// twice, or the padded count is below `recipients.len()` or above
/// [`crate::MAX_RECIPIENTS`].
///
/// Returns [`Error::InvalidLength`] if the input exceeds [`crate::MAX_PAYLOAD_LEN`],
/// or `padded_len` returns less than its input or more than [`crate::MAX_MESSAGE_LEN`].
/// Other failures return [`Error::Io`], [`Error::Randomness`] or [`Error::Cryptography`].
pub fn encrypt_with_padding(
    sender: &SecretKey,
    recipients: &[PublicKey],
    padded_recipient_count: usize,
    padded_len: impl FnOnce(u64) -> u64,
    body: impl Read,
    output: impl Write,
) -> Result<(), Error> {
    header::encrypt_stream(
        sender,
        recipients,
        padded_recipient_count,
        padded_len,
        body,
        output,
    )
}

/// The result of checking a whole message with [`authenticate`].
#[derive(Debug, PartialEq, Eq)]
pub struct Authentication {
    /// The matching sender and recipient public keys.
    pub identities: Identities,
    /// Size of the original file in bytes, excluding all padding.
    pub payload_len: u64,
}

/// Wraps an unframed or bounded stream, enforcing a uniform `max_frame + 1`
/// ceiling across both normal reads and rejection draining (§6.2).
pub(crate) struct FrameReader<R> {
    inner: R,
    bytes_read: u64,
    max_frame: u64,
    eof: bool,
    exceeded: bool,
}

impl<R: Read> FrameReader<R> {
    pub(crate) fn new(inner: R, max_frame: u64) -> Self {
        Self {
            inner,
            bytes_read: 0,
            max_frame,
            eof: false,
            exceeded: false,
        }
    }

    pub(crate) fn drain_on_reject(&mut self) -> Result<(), Error> {
        if self.eof || self.exceeded {
            return Ok(());
        }
        let mut buf = [0u8; 8192];
        while !self.eof && !self.exceeded {
            let cap = (self.max_frame + 1 - self.bytes_read).min(buf.len() as u64) as usize;
            match self.inner.read(&mut buf[..cap]) {
                Ok(0) => self.eof = true,
                Ok(n) => {
                    self.bytes_read += n as u64;
                    if self.bytes_read > self.max_frame {
                        self.exceeded = true;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::Io(e)),
            }
        }
        Ok(())
    }

    pub(crate) fn has_trailing_byte(&mut self) -> Result<bool, Error> {
        if self.exceeded {
            return Ok(true);
        }
        if self.eof {
            return Ok(false);
        }
        let mut byte = [0u8; 1];
        loop {
            match self.inner.read(&mut byte) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(false);
                }
                Ok(_) => {
                    self.bytes_read += 1;
                    if self.bytes_read > self.max_frame {
                        self.exceeded = true;
                    }
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::Io(e)),
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn inner(&self) -> &R {
        &self.inner
    }

    /// Prepend `retained` lookahead bytes ahead of the unread tail while
    /// preserving total `bytes_read` accounting and `max_frame` enforcement.
    pub(crate) fn with_retained(
        self,
        retained: Vec<u8>,
    ) -> FrameReader<io::Chain<io::Cursor<Vec<u8>>, R>> {
        let len = retained.len() as u64;
        FrameReader {
            inner: io::Cursor::new(retained).chain(self.inner),
            bytes_read: self.bytes_read - len,
            max_frame: self.max_frame,
            eof: false,
            exceeded: self.exceeded,
        }
    }
}

impl<R: Read> Read for FrameReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.exceeded {
            return Ok(0);
        }
        let allowed = (self.max_frame + 1 - self.bytes_read).min(buf.len() as u64) as usize;
        if allowed == 0 {
            self.exceeded = true;
            return Ok(0);
        }
        loop {
            match self.inner.read(&mut buf[..allowed]) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(0);
                }
                Ok(n) => {
                    self.bytes_read += n as u64;
                    if self.bytes_read > self.max_frame {
                        self.exceeded = true;
                        // Return the bytes up to max_frame only if any fell within it;
                        // the next read or trailing check will observe exceeded.
                        let valid = n.saturating_sub((self.bytes_read - self.max_frame) as usize);
                        return Ok(valid);
                    }
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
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

struct CountingWriter<'a>(&'a mut dyn Write, bool);

impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !buf.is_empty() {
            self.1 = true;
        }
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn verify_message(
    identities: &[SecretKey],
    senders: &[PublicKey],
    input: impl Read,
    output: Option<&mut dyn Write>,
) -> Result<Authentication, Error> {
    if identities.is_empty() || senders.is_empty() {
        return Err(Error::InvalidMessage);
    }
    let mut reader = FrameReader::new(input, MAX_MESSAGE_LEN);
    let opened = match header::read(&mut reader, identities, senders) {
        Ok(opened) => opened,
        Err(Error::InvalidMessage) => {
            reader.drain_on_reject()?;
            return Err(Error::InvalidMessage);
        }
        Err(err) => return Err(err),
    };
    let retained = opened.retained.clone();
    let mut stream = reader.with_retained(retained);
    let result = match output {
        Some(out) => {
            let mut counted = CountingWriter(out, false);
            let res = chunks::verify_body(&opened, &mut stream, Some(&mut counted));
            if matches!(res, Err(Error::InvalidMessage)) && !counted.1 {
                stream.drain_on_reject()?;
            }
            res
        }
        None => {
            let res = chunks::verify_body(&opened, &mut stream, None);
            if matches!(res, Err(Error::InvalidMessage)) {
                stream.drain_on_reject()?;
            }
            res
        }
    };
    let payload_len = result?;
    Ok(Authentication {
        identities: opened.identities,
        payload_len,
    })
}

/// Verify an entire encrypted message without decrypting the file contents.
///
/// Supply your secret keys in `identities` and the public keys of senders
/// you trust in `senders`. On success you get the matching public keys
/// and the original file size.
///
/// The input must end immediately after the message. On any authentication
/// failure, the function drains the remaining input (up to `MAX_MESSAGE_LEN + 1`
/// bytes) before returning [`Error::InvalidMessage`].
///
/// # Errors
/// Returns [`Error::InvalidMessage`] if verification fails or the keys
/// don't match, and [`Error::Io`] if reading fails.
pub fn authenticate(
    identities: &[SecretKey],
    senders: &[PublicKey],
    input: impl Read,
) -> Result<Authentication, Error> {
    verify_message(identities, senders, input, None)
}

/// Verify and decrypt one complete message in a single pass.
///
/// Supply your secret keys in `identities` and the public keys of senders
/// you trust in `senders`. On success this returns the matching public keys.
///
/// Each 16 MiB chunk is verified before the function writes it to `output`.
/// Verification can still fail after the last byte of the original file
/// has been written, for example if the padding or trailer is corrupt or
/// extra bytes follow the message. If readers must see only complete files,
/// write to a temporary file and rename it on success.
///
/// The input must end immediately after the message. If verification fails
/// before any plaintext is released, the function reads and discards the
/// remaining input (up to `MAX_MESSAGE_LEN + 1` bytes) before returning
/// [`Error::InvalidMessage`].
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
    let message = verify_message(identities, senders, input, Some(&mut output))?;
    output.flush()?;
    Ok(message.identities)
}

/// A reader that lets you seek through the original file inside an encrypted message.
///
/// Use [`decrypt_reader`] to open the message. You can seek to any byte
/// offset from zero through [`Self::payload_len`], inclusive. Seeking
/// outside that range returns [`io::ErrorKind::InvalidInput`].
///
/// The reader caches one decrypted chunk of up to 16 MiB. Each time it
/// loads a chunk, it verifies the whole chunk against `H_0` (chunk 0) or
/// its chunk signature `σ_i` (chunk `i ≥ 1`) before decrypting it.
/// [`BufRead::fill_buf`] borrows the bytes from the current position to the
/// end of the cached chunk.
pub struct DecryptReader<R> {
    input: R,
    state: SeekableState,
    position: u64,
    cached: Option<u64>,
    buffer: Zeroizing<Vec<u8>>,
}

/// Open an encrypted message so you can read part of the original file in `O(1)` seeks.
///
/// Use the same keys as for [`decrypt`]. The message must occupy the rest
/// of `input` from its current position. This function checks the sender's
/// header signature, trailer signature (for multi-chunk messages) and
/// encrypted message size, then returns the matching public keys and a
/// reader at the start of the original file.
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
/// let mut message = Vec::new();
/// encrypt(&alice, &[bob.public_key()], b"Hello, Bob.".as_slice(), &mut message)?;
///
/// let (_, mut file) = decrypt_reader(&[bob], &[alice.public_key()], Cursor::new(message))?;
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
    if identities.is_empty() || senders.is_empty() {
        return Err(Error::InvalidMessage);
    }
    let base = input.stream_position()?;
    let end = input.seek(SeekFrom::End(0))?;
    let frame_len = end.checked_sub(base).ok_or(Error::InvalidMessage)?;
    if frame_len < (PREFIX + RECIPIENT_ENTRY_SIZE) as u64 || frame_len > MAX_MESSAGE_LEN {
        return Err(Error::InvalidMessage);
    }
    input.seek(SeekFrom::Start(base))?;
    let mut reader = FrameReader::new((&mut input).take(frame_len), frame_len);
    let opened = header::read(&mut reader, identities, senders)?;
    let matched = Identities {
        sender: opened.identities.sender.clone(),
        recipient: opened.identities.recipient.clone(),
    };
    let state = SeekableState::open(opened, base, frame_len, &mut input)?;
    input.seek(SeekFrom::Start(end))?;
    let capacity = state.payload_len.min(CHUNK_SIZE as u64) as usize;
    let reader = DecryptReader {
        input,
        state,
        position: 0,
        cached: None,
        buffer: Zeroizing::new(vec![0; capacity]),
    };
    Ok((matched, reader))
}

impl<R> DecryptReader<R> {
    /// Size of the original file in bytes, as signed by the sender.
    pub fn payload_len(&self) -> u64 {
        self.state.payload_len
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
        let index = self.position / CHUNK_SIZE as u64;
        let len = self.state.chunk_len(index).unwrap();
        if self.cached != Some(index) {
            // A failed read may have overwritten the previously cached chunk.
            self.cached = None;
            self.state
                .read_chunk(&mut self.input, index, &mut self.buffer[..len])
                .map_err(|err| match err {
                    Error::Io(e) => e,
                    _ => io::Error::new(io::ErrorKind::InvalidData, Error::InvalidMessage),
                })?;
            self.cached = Some(index);
        }
        let offset = (self.position % CHUNK_SIZE as u64) as usize;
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
    fn reloaded_chunks_are_reverified() {
        let keys = [SecretKey::generate().unwrap()];
        let recipients = [keys[0].public_key()];
        let mut frame = Vec::new();
        encrypt(
            &keys[0],
            &recipients,
            io::repeat(7).take(CHUNK_SIZE as u64 + 1),
            &mut frame,
        )
        .unwrap();
        let (_, mut reader) = decrypt_reader(&keys, &recipients, Cursor::new(frame)).unwrap();
        reader.seek(SeekFrom::End(-1)).unwrap();
        assert_eq!(reader.fill_buf().unwrap(), &[7]);
        // Flip the single ciphertext byte of chunk 1 (just before the 4659-byte trailer).
        let ct1_pos = reader.input.get_ref().len() - crate::layout::TRAILER_SIZE - 1;
        reader.input.get_mut()[ct1_pos] ^= 1;
        // Cached chunk 1 still returns ok.
        assert_eq!(reader.fill_buf().unwrap(), &[7]);
        // Switching to chunk 0 evicts cache; reloading chunk 1 must fail.
        reader.rewind().unwrap();
        assert_eq!(reader.fill_buf().unwrap().len(), CHUNK_SIZE);
        reader.seek(SeekFrom::End(-1)).unwrap();
        assert_eq!(
            reader.fill_buf().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
