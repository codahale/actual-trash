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

/// The authenticated sender and the first matching recipient in wire order.
#[derive(Debug, PartialEq, Eq)]
pub struct Identities {
    /// The first acceptable sender that matched the message commitment.
    pub sender: PublicKey,
    /// The first matching recipient in the message's slot order.
    pub recipient: PublicKey,
}

/// Encrypt in one pass with one slot per recipient and no trailing padding.
///
/// The input can be a pipe. The output must support seeking and overwriting
/// reserved positions. Write to a new file or truncate it at the final cursor
/// position. Discard partial output on error.
///
/// # Errors
/// See [`encrypt_with_padding`].
pub fn encrypt(
    sender: &SecretKey,
    recipients: &[PublicKey],
    body: impl Read,
    output: impl Write + Seek,
) -> Result<(), Error> {
    encrypt_with_padding(sender, recipients, recipients.len(), |n| n, body, output)
}

/// Encrypt with an application-selected slot capacity and total frame size.
///
/// Extra slots contain random filler. At plaintext EOF, `padded_len` receives
/// the minimum frame length in bytes, including the header and encrypted tree.
/// Return that length to omit trailing padding, or a larger length up to
/// [`crate::MAX_MESSAGE_LEN`]. For example, `|n| n.next_power_of_two()` rounds
/// the frame up to a power of two. Output requirements are as in [`encrypt`].
///
/// # Errors
/// Returns [`Error::InvalidRecipients`] unless there are distinct recipients
/// with `1 <= recipients.len() <= slots <= MAX_RECIPIENTS`. Invalid payload
/// and frame lengths return [`Error::InvalidLength`]. Other failures return
/// [`Error::Io`], [`Error::Randomness`] or [`Error::Cryptography`].
pub fn encrypt_with_padding(
    sender: &SecretKey,
    recipients: &[PublicKey],
    slots: usize,
    padded_len: impl FnOnce(u64) -> u64,
    body: impl Read,
    mut output: impl Write + Seek,
) -> Result<(), Error> {
    let pending = header::write(&mut output, sender, recipients, slots)?;
    let (length, root) = tree::write(body, &mut output, &pending.dem())?;
    pending.finish(&mut output, length, &root, padded_len)
}

/// Information returned by [`authenticate`] after verifying the entire message.
#[derive(Debug, PartialEq, Eq)]
pub struct Authentication {
    /// The sender and recipient selected as in [`decrypt`].
    pub identities: Identities,
    /// Size of the plaintext in bytes.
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

/// Authenticate a complete frame through EOF without decrypting its payload.
///
/// For an externally declared length, use [`authenticate_frame`].
///
/// # Errors
/// Returns [`Error::InvalidMessage`] on rejection or [`Error::Io`] on read failure.
pub fn authenticate(
    identities: &[SecretKey],
    senders: &[PublicKey],
    input: impl Read,
) -> Result<Authentication, Error> {
    verify_message(identities, senders, input, None, None)
}

/// Authenticate exactly `frame_len` bytes without reading into the next frame.
///
/// # Errors
/// As for [`authenticate`]. A mismatch between the signed length and the
/// external frame length returns [`Error::InvalidMessage`].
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

/// Authenticate and decrypt one frame through EOF in a single pass.
///
/// Each leaf is authenticated before its plaintext is written. A later error
/// may leave an authenticated prefix or even all plaintext in the output.
/// Only success confirms the complete frame, including padding and EOF.
/// Stage output if it must be published atomically.
///
/// Rejection before sender verification drains the input through EOF. For
/// an externally declared length, use [`decrypt_frame`]. [`Read::take`]
/// alone allows EOF before the declared boundary.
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

/// Decrypt exactly `frame_len` bytes without reading into the next frame.
///
/// Checks the signed length before writing plaintext. As with [`decrypt`],
/// later failures may leave partial output and unread input in this frame.
///
/// # Errors
/// As for [`decrypt`]. A mismatch between the signed length and the external
/// frame length returns [`Error::InvalidMessage`].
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

/// A seekable plaintext view returned by [`decrypt_reader`].
///
/// Positions range from zero through the plaintext length, inclusive.
/// Seeking outside that range returns [`io::ErrorKind::InvalidInput`]. Each cache miss
/// verifies the path from the original signed root and the entire leaf before
/// decryption. [`BufRead::fill_buf`] borrows the remainder of that leaf.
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

/// Verify the signed opening and frame length from the current position to
/// EOF, then return a reader at plaintext offset zero.
///
/// Reads authenticate only the requested leaves and their paths. Even reading
/// to EOF skips padding verification. Use [`authenticate`] or [`decrypt`] to
/// check the complete message.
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
        start: base + header_len(message.slots)?,
        body: message.body,
        position: 0,
        cached: None,
        buffer: Zeroizing::new(vec![0; capacity]),
    };
    Ok((message.identities, reader))
}

impl<R> DecryptReader<R> {
    /// Total authenticated plaintext length in bytes.
    pub fn payload_len(&self) -> u64 {
        self.body.plaintext_len()
    }

    /// Return the ciphertext reader without seeking it. It starts at EOF
    /// and each successful leaf load leaves it just after that leaf.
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
