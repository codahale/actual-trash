//! Message operations (§6).
use std::{
    borrow::Borrow,
    fmt,
    io::{self, BufRead, Read, Seek, SeekFrom, Write},
};

use crate::{
    CHUNK_SIZE, DecapsulationKey1024, EncapsulationKey1024, Error, MAX_MESSAGE_LEN, Padding,
    SigningKey256s, VerifyingKey256s,
    chunks::{self, ChunkBuf, SeekableState},
    header,
    layout::{PREFIX, RECIPIENT_ENTRY_SIZE},
};

/// The authenticated sender verifying key and matched recipient target of a message (§6.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identities {
    /// The authenticated 64-byte sender verifying key `vk_S`.
    pub sender: VerifyingKey256s,
    /// The matched recipient target `(vk_R, ek_R)` corresponding to the local
    /// receiver key pair that opened the message.
    ///
    /// Matches are selected in recipient-entry order within the message first,
    /// and then in local receiver-key order.
    pub recipient: (VerifyingKey256s, EncapsulationKey1024),
}

/// Sign a file and encrypt it once for all recipient targets (§6.1).
///
/// Supply the sender's `SLH-DSA-SHAKE-256s` signing key and each recipient's
/// `(vk_R, ek_R)` key pair. The same verifying key `vk_R` may appear in
/// multiple targets with distinct encapsulation keys, and the same
/// encapsulation key `ek_R` may appear under distinct identities; duplicate
/// `(vk_R, ek_R)` targets are rejected.
///
/// `padding` configures [`Padding::recipients`] (dummy entries appended to the
/// header) and [`Padding::message`] (trailing padding bytes appended after the
/// encrypted body). [`Padding::default`] and [`Padding::padme`] use
/// [`crate::PaddingPolicy::Padme`] for both; [`Padding::none`] omits all
/// padding.
///
/// This function reads `body` once, writes the ciphertext once without
/// seeking, and flushes `output` on success, so both input and output can be
/// pipes. Discard any partial output on error.
///
/// # Errors
/// Returns [`Error::InvalidRecipients`] if the list is empty, a `(vk_R, ek_R)`
/// target appears twice, or real plus dummy entries exceed
/// [`crate::MAX_RECIPIENTS`].
///
/// Returns [`Error::InvalidLength`] if the input exceeds [`crate::MAX_PAYLOAD_LEN`],
/// or the unpadded message plus trailing padding exceeds [`crate::MAX_MESSAGE_LEN`].
/// Other failures return [`Error::Io`], [`Error::Randomness`], or [`Error::Cryptography`].
pub fn encrypt(
    sender: &SigningKey256s,
    recipients: &[(&VerifyingKey256s, &EncapsulationKey1024)],
    padding: Padding,
    body: impl Read,
    output: impl Write,
) -> Result<(), Error> {
    header::encrypt_stream(sender, recipients, &padding, body, output)
}

/// Options controlling encrypted message decryption and verification (§6.2).
///
/// Defaults to accepting up to [`crate::MAX_RECIPIENTS`] padded recipients.
/// Use [`Self::with_max_recipients`] to tighten the recipient discovery and
/// header limit for callers that want stricter CPU or bandwidth bounds.
///
/// # Examples
///
/// ```
/// use actual_trash::{DecryptOptions, MAX_RECIPIENTS};
///
/// let default = DecryptOptions::default();
/// assert_eq!(default.max_recipients(), MAX_RECIPIENTS);
///
/// let tighter = DecryptOptions::new().with_max_recipients(1024)?;
/// assert_eq!(tighter.max_recipients(), 1024);
/// # Ok::<(), actual_trash::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecryptOptions {
    max_recipients: usize,
}

impl Default for DecryptOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl DecryptOptions {
    /// Create options with the default limits ([`crate::MAX_RECIPIENTS`]
    /// padded recipients).
    pub const fn new() -> Self {
        Self {
            max_recipients: crate::MAX_RECIPIENTS,
        }
    }

    /// Maximum padded recipient count to scan and accept.
    pub const fn max_recipients(self) -> usize {
        self.max_recipients
    }

    /// Limit recipient discovery and the signed padded recipient count `s` to
    /// at most `max_recipients` entries (`1..=MAX_RECIPIENTS`).
    ///
    /// Messages whose signed padded recipient count exceeds `max_recipients`
    /// fail with [`Error::InvalidMessage`] even if a matching entry appears
    /// within the first `max_recipients` slots.
    ///
    /// # Errors
    /// Returns [`Error::InvalidRecipients`] if `max_recipients` is zero or
    /// exceeds [`crate::MAX_RECIPIENTS`].
    pub fn with_max_recipients(mut self, max_recipients: usize) -> Result<Self, Error> {
        if !(1..=crate::MAX_RECIPIENTS).contains(&max_recipients) {
            return Err(Error::InvalidRecipients);
        }
        self.max_recipients = max_recipients;
        Ok(self)
    }
}

/// The result of checking a whole message with [`authenticate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authentication {
    /// The authenticated sender identity and matched recipient target.
    pub identities: Identities,
    /// Size of the original file in bytes, excluding all padding.
    pub payload_len: u64,
}

/// Wraps an input stream, enforcing the `max_frame` ceiling and prepending
/// retained recipient-search lookahead bytes (§6.2).
pub(crate) struct FrameReader<R> {
    inner: R,
    retained: Vec<u8>,
    retained_pos: usize,
    bytes_read: u64,
    max_frame: u64,
    eof: bool,
    exceeded: bool,
}

impl<R: Read> FrameReader<R> {
    pub(crate) fn new(inner: R, max_frame: u64) -> Self {
        Self {
            inner,
            retained: Vec::new(),
            retained_pos: 0,
            bytes_read: 0,
            max_frame,
            eof: false,
            exceeded: false,
        }
    }

    pub(crate) fn has_trailing_byte(&mut self) -> Result<bool, Error> {
        if self.retained_pos < self.retained.len() || self.exceeded {
            return Ok(true);
        }
        if self.eof {
            return Ok(false);
        }
        let mut byte = [0u8; 1];
        let n = self.read(&mut byte)?;
        Ok(n > 0 || self.exceeded)
    }

    #[cfg(test)]
    pub(crate) fn inner(&self) -> &R {
        &self.inner
    }

    /// Prepend `retained` lookahead bytes ahead of the unread tail while
    /// preserving `max_frame` enforcement even if `inner` already crossed it.
    pub(crate) fn with_retained(mut self, retained: Vec<u8>) -> Self {
        debug_assert_eq!(self.retained_pos, self.retained.len());
        self.retained = retained;
        self.retained_pos = 0;
        self
    }
}

impl<R: Read> Read for FrameReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.retained_pos < self.retained.len() {
            let avail = &self.retained[self.retained_pos..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            self.retained_pos += n;
            if self.retained_pos == self.retained.len() {
                self.retained = Vec::new();
                self.retained_pos = 0;
            }
            return Ok(n);
        }
        if self.eof || self.exceeded {
            return Ok(0);
        }
        let allowed = (self.max_frame + 1 - self.bytes_read).min(buf.len() as u64) as usize;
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

fn verify_message<S: Borrow<VerifyingKey256s>>(
    receivers: &[(&VerifyingKey256s, &DecapsulationKey1024)],
    senders: &[S],
    options: DecryptOptions,
    input: impl Read,
    output: Option<&mut dyn Write>,
) -> Result<Authentication, Error> {
    if receivers.is_empty() || senders.is_empty() {
        return Err(Error::InvalidMessage);
    }
    let mut reader = FrameReader::new(input, MAX_MESSAGE_LEN);
    let mut opened = header::read(&mut reader, receivers, senders, options.max_recipients)?;
    let retained = std::mem::take(&mut opened.retained);
    let mut stream = reader.with_retained(retained);
    let payload_len = chunks::verify_body(&opened, &mut stream, output)?;
    Ok(Authentication {
        identities: opened.identities,
        payload_len,
    })
}

/// Verify an entire encrypted message without decrypting the file contents (§6.2.1).
///
/// Supply your receiver `(vk_R, dk_R)` pairs in `receivers` and acceptable
/// sender verifying keys (`VerifyingKey256s` or `&VerifyingKey256s`) in
/// `senders`. On success returns the matched identities and original file size.
///
/// # Errors
/// Returns [`Error::InvalidMessage`] for empty key lists, malformed or
/// truncated messages, missing matches, or failed authentication, and
/// [`Error::Io`] if reading fails.
pub fn authenticate<S: Borrow<VerifyingKey256s>>(
    receivers: &[(&VerifyingKey256s, &DecapsulationKey1024)],
    senders: &[S],
    input: impl Read,
) -> Result<Authentication, Error> {
    authenticate_with_options(receivers, senders, DecryptOptions::default(), input)
}

/// Verify an entire encrypted message without decrypting the file contents,
/// applying the caller-configured [`DecryptOptions`].
///
/// # Errors
/// Returns [`Error::InvalidMessage`] for empty key lists, malformed or
/// truncated messages, missing matches, messages exceeding
/// [`DecryptOptions::max_recipients`], or failed authentication, and
/// [`Error::Io`] if reading fails.
pub fn authenticate_with_options<S: Borrow<VerifyingKey256s>>(
    receivers: &[(&VerifyingKey256s, &DecapsulationKey1024)],
    senders: &[S],
    options: DecryptOptions,
    input: impl Read,
) -> Result<Authentication, Error> {
    verify_message(receivers, senders, options, input, None)
}

/// Verify and decrypt one complete message in a single pass (§6.2).
///
/// Supply your receiver `(vk_R, dk_R)` pairs in `receivers` and acceptable
/// sender verifying keys (`VerifyingKey256s` or `&VerifyingKey256s`) in
/// `senders`. On success this flushes `output` and returns the authenticated
/// sender verifying key and matched recipient target.
///
/// Each 16 MiB chunk is verified before the function writes it to `output`.
/// Verification can still fail after the last byte of the original file has
/// been written, for example if the padding or trailer is corrupt or extra
/// bytes follow the message. If readers must see only complete files, write to
/// a temporary file and rename it on success.
///
/// # Errors
/// Returns [`Error::InvalidMessage`] for empty key lists, malformed or
/// truncated messages, missing matches, or failed authentication. Other read,
/// write, and flush failures return [`Error::Io`].
pub fn decrypt<S: Borrow<VerifyingKey256s>>(
    receivers: &[(&VerifyingKey256s, &DecapsulationKey1024)],
    senders: &[S],
    input: impl Read,
    output: impl Write,
) -> Result<Identities, Error> {
    decrypt_with_options(receivers, senders, DecryptOptions::default(), input, output)
}

/// Verify and decrypt one complete message in a single pass, applying the
/// caller-configured [`DecryptOptions`].
///
/// # Errors
/// Returns [`Error::InvalidMessage`] for empty key lists, malformed or
/// truncated messages, missing matches, messages exceeding
/// [`DecryptOptions::max_recipients`], or failed authentication. Other read,
/// write, and flush failures return [`Error::Io`].
pub fn decrypt_with_options<S: Borrow<VerifyingKey256s>>(
    receivers: &[(&VerifyingKey256s, &DecapsulationKey1024)],
    senders: &[S],
    options: DecryptOptions,
    input: impl Read,
    mut output: impl Write,
) -> Result<Identities, Error> {
    let message = verify_message(receivers, senders, options, input, Some(&mut output))?;
    output.flush()?;
    Ok(message.identities)
}

/// A reader that lets you seek through the original file inside an encrypted message (§6.2.2).
///
/// Use [`decrypt_reader`] to open the message. You can seek to any byte
/// offset from zero through [`Self::payload_len`], inclusive. Seeking
/// outside that range returns [`io::ErrorKind::InvalidInput`].
///
/// The reader caches one decrypted chunk of up to 16 MiB and verified hypertree
/// subtree roots. Each time it loads a chunk, it verifies its subtree
/// certificates (when multi-chunk) and WOTS+ proof or `H_0` before decrypting
/// it, reporting authentication failures as [`io::ErrorKind::InvalidData`].
pub struct DecryptReader<R> {
    input: R,
    state: SeekableState,
    position: u64,
    cached: Option<u64>,
    buffer: ChunkBuf,
}

/// Open an encrypted message so you can read part of the original file in `O(1)` seeks (§6.2.2).
///
/// Use the same keys as for [`decrypt`]. The message must occupy the rest of
/// `input` from its current position. This function checks the sender's header
/// signature, trailer WOTS+ signature (for multi-chunk messages), and encrypted
/// message size, then returns the matched identities and a reader at the start
/// of the original file.
///
/// The reader verifies only the subtree certificates and chunks you read. It
/// skips padding even if you read to the end. Use [`authenticate`] or
/// [`decrypt`] to verify the entire message.
///
/// # Errors
/// Opening failures return [`Error::InvalidMessage`] or [`Error::Io`].
/// Subsequent reads report authentication failures as [`io::ErrorKind::InvalidData`].
pub fn decrypt_reader<R: Read + Seek, S: Borrow<VerifyingKey256s>>(
    receivers: &[(&VerifyingKey256s, &DecapsulationKey1024)],
    senders: &[S],
    input: R,
) -> Result<(Identities, DecryptReader<R>), Error> {
    decrypt_reader_with_options(receivers, senders, DecryptOptions::default(), input)
}

/// Open an encrypted message for `O(1)` seekable range reads, applying the
/// caller-configured [`DecryptOptions`].
///
/// # Errors
/// Opening failures (including messages exceeding
/// [`DecryptOptions::max_recipients`]) return [`Error::InvalidMessage`] or
/// [`Error::Io`]. Subsequent reads report authentication failures as
/// [`io::ErrorKind::InvalidData`].
pub fn decrypt_reader_with_options<R: Read + Seek, S: Borrow<VerifyingKey256s>>(
    receivers: &[(&VerifyingKey256s, &DecapsulationKey1024)],
    senders: &[S],
    options: DecryptOptions,
    mut input: R,
) -> Result<(Identities, DecryptReader<R>), Error> {
    if receivers.is_empty() || senders.is_empty() {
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
    let opened = header::read(&mut reader, receivers, senders, options.max_recipients)?;
    let matched = opened.identities.clone();
    let state = SeekableState::open(opened, base, frame_len, &mut input)?;
    input.seek(SeekFrom::Start(end))?;
    let reader = DecryptReader {
        input,
        state,
        position: 0,
        cached: None,
        buffer: ChunkBuf::sensitive(Vec::new()),
    };
    Ok((matched, reader))
}

impl<R: fmt::Debug> fmt::Debug for DecryptReader<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptReader")
            .field("input", &self.input)
            .field("position", &self.position)
            .field("payload_len", &self.state.payload_len)
            .field("cached", &self.cached)
            .finish()
    }
}

impl<R> DecryptReader<R> {
    /// Size of the original file in bytes, as signed by the sender.
    pub fn payload_len(&self) -> u64 {
        self.state.payload_len
    }

    /// Borrow the underlying encrypted input.
    pub fn get_ref(&self) -> &R {
        &self.input
    }

    /// Return the underlying encrypted input without changing its position.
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
            self.cached = None;
            self.state
                .read_chunk(&mut self.input, index, &mut self.buffer)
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
        self.position = self
            .position
            .saturating_add(amt as u64)
            .min(self.payload_len());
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
#[path = "signcryption/properties.rs"]
mod properties;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reloaded_chunks_are_reverified() {
        let sk = SigningKey256s::from_seed(&[9; 96]);
        let dk = DecapsulationKey1024::from_seed(&[9; 64]).unwrap();
        let vk = sk.verifying_key();
        let mut frame = Vec::new();
        encrypt(
            &sk,
            &[(vk, dk.encapsulation_key())],
            Padding::none(),
            io::repeat(7).take(CHUNK_SIZE as u64 + 1),
            &mut frame,
        )
        .unwrap();
        let (_, mut reader) = decrypt_reader(&[(vk, &dk)], &[vk], Cursor::new(frame)).unwrap();
        reader.seek(SeekFrom::End(-1)).unwrap();
        assert_eq!(reader.fill_buf().unwrap(), &[7]);
        let ct1_pos = reader.input.get_ref().len() - crate::layout::TRAILER_SIZE - 1;
        reader.input.get_mut()[ct1_pos] ^= 1;
        assert_eq!(reader.fill_buf().unwrap(), &[7]);
        reader.rewind().unwrap();
        assert_eq!(reader.fill_buf().unwrap().len(), CHUNK_SIZE);
        reader.seek(SeekFrom::End(-1)).unwrap();
        assert_eq!(
            reader.fill_buf().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
