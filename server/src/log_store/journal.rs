//! One transaction per record. All integers are big endian.
//! Header: ATLG, version, SHA-512 of the canonical configuration, SHA-512 of that header.
//! Record: u16 payload length, u8 type, u64 ordinal (starting at 1), payload,
//! SHA-512(previous checksum || record excluding checksum). The header checksum
//! seeds the chain. Checksums detect torn writes. They cannot authenticate backups.
//!
//! The three payloads are an event charge followed by its u32-framed event,
//! a 136-byte checkpoint body and log signature, or a witness ID and signature.
//! Charges use a mode byte (0 exempt, 1 global, 2 global and per-identity)
//! and the inclusive u64 window end, zero for mode 0.
//!
//! There is never more than one unsynced append. The maximum record is shorter
//! than any two records, even if the damaged length field cannot be trusted.

use super::{Error, Result};
use crate::admission::{CHARGE_SIZE, Charge};
use actual_trash_keys::{
    Event,
    checkpoint::{COSIGNATURE_SIZE, SIGNED_SIZE},
    tlog::{Hash, leaf_hash},
};
use std::{
    fs::{File, OpenOptions},
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
};
use verified_garbage::hashes::sha512::Sha512;

const MAGIC: &[u8; 5] = b"ATLG\x01";
const DIGEST: usize = size_of::<Hash>();
const BINDING_END: usize = MAGIC.len() + DIGEST;
const HEADER: usize = BINDING_END + DIGEST;
const PREFIX: usize = 2 + 1 + 8;
const FRAME_PREFIX: usize = size_of::<u32>();
const EVENT_PREFIX: usize = CHARGE_SIZE + FRAME_PREFIX;
const MAX_PAYLOAD: usize = EVENT_PREFIX + Event::MAX_SIZE;
const MAX_RECORD: usize = PREFIX + MAX_PAYLOAD + DIGEST;
const _: () = {
    assert!(MAX_PAYLOAD <= u16::MAX as usize);
    assert!(COSIGNATURE_SIZE <= SIGNED_SIZE && SIGNED_SIZE <= MAX_PAYLOAD);
    assert!(COSIGNATURE_SIZE <= EVENT_PREFIX + Event::SIZES[0]);
    assert!(MAX_RECORD < 2 * (PREFIX + COSIGNATURE_SIZE + DIGEST));
};

pub(super) const EVENT: u8 = 1;
pub(super) const CHECKPOINT: u8 = 2;
pub(super) const COSIGNATURE: u8 = 3;

pub(super) struct Frame {
    offset: u64,
    len: usize,
}

impl Frame {
    pub fn new(record: u64, raw_len: usize) -> Result<Self> {
        Ok(Self {
            offset: record
                .checked_add((PREFIX + CHARGE_SIZE) as u64)
                .ok_or(Error::Corrupt)?,
            len: FRAME_PREFIX + raw_len,
        })
    }
}

fn valid_size(tag: u8, len: usize) -> bool {
    match tag {
        EVENT => len
            .checked_sub(EVENT_PREFIX)
            .is_some_and(|n| Event::SIZES.contains(&n)),
        CHECKPOINT => len == SIGNED_SIZE,
        COSIGNATURE => len == COSIGNATURE_SIZE,
        _ => false,
    }
}

fn header(binding: &[u8]) -> [u8; HEADER] {
    let mut out = [0; HEADER];
    out[..MAGIC.len()].copy_from_slice(MAGIC);
    out[MAGIC.len()..BINDING_END].copy_from_slice(&Sha512::digest(binding));
    let check = Sha512::digest(&out[..BINDING_END]);
    out[BINDING_END..].copy_from_slice(&check);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Cursor {
    pub end: u64,
    ordinal: u64,
    previous: Hash,
}

impl Cursor {
    fn checksum(&self, bytes: &[u8]) -> Hash {
        let mut h = Sha512::default();
        h.update(&self.previous);
        h.update(bytes);
        h.finalize()
    }

    fn encode(&self, tag: u8, first: &[u8], second: &[u8]) -> Result<Vec<u8>> {
        let len = first.len() + second.len();
        if !valid_size(tag, len) {
            return Err(Error::Corrupt);
        }
        let mut out = Vec::with_capacity(PREFIX + len + DIGEST);
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.push(tag);
        out.extend_from_slice(&(self.ordinal + 1).to_be_bytes());
        out.extend_from_slice(first);
        out.extend_from_slice(second);
        out.extend_from_slice(&self.checksum(&out));
        Ok(out)
    }

    fn advance(&mut self, record: &[u8]) {
        self.end += record.len() as u64;
        self.ordinal += 1;
        self.previous = *record.last_chunk().unwrap();
    }
}

fn scan(
    mut input: impl Read,
    len: u64,
    binding: &[u8],
    repair: bool,
    mut apply: impl FnMut(u64, u8, &[u8]) -> Result<()>,
) -> Result<Cursor> {
    let mut start = [0; HEADER];
    if len < HEADER as u64 {
        return Err(Error::Schema);
    }
    input.read_exact(&mut start)?;
    if !start.starts_with(MAGIC) {
        return Err(Error::Schema);
    }
    if Sha512::digest(&start[..BINDING_END]) != start[BINDING_END..] {
        return Err(Error::Corrupt);
    }
    if start != header(binding) {
        return Err(Error::Configuration);
    }
    let mut cursor = Cursor {
        end: HEADER as u64,
        ordinal: 0,
        previous: *start.last_chunk().unwrap(),
    };
    let mut buf = vec![0; MAX_RECORD];
    while cursor.end < len {
        let remaining = len - cursor.end;
        let tail = || {
            if repair && remaining <= MAX_RECORD as u64 {
                Ok(cursor.clone())
            } else {
                Err(Error::Audit(format!(
                    "record {} at byte {} (incomplete or invalid checksum)",
                    cursor.ordinal + 1,
                    cursor.end
                )))
            }
        };
        if remaining < PREFIX as u64 {
            input.read_exact(&mut buf[..remaining as usize])?;
            return tail();
        }
        input.read_exact(&mut buf[..PREFIX])?;
        let n = u16::from_be_bytes(*buf.first_chunk().unwrap()) as usize;
        let size = PREFIX + n + DIGEST;
        if size as u64 > remaining || size > MAX_RECORD {
            // Propagate read errors even for the suffix we are about to discard.
            if remaining <= MAX_RECORD as u64 {
                input.read_exact(&mut buf[PREFIX..remaining as usize])?;
            }
            return tail();
        }
        input.read_exact(&mut buf[PREFIX..size])?;
        let (body, checksum) = buf[..size].split_last_chunk::<DIGEST>().unwrap();
        if &cursor.checksum(body) != checksum {
            if remaining <= MAX_RECORD as u64 {
                input.read_exact(&mut buf[size..remaining as usize])?;
            }
            return tail();
        }
        let ordinal = u64::from_be_bytes(buf[3..PREFIX].try_into().unwrap());
        if ordinal != cursor.ordinal + 1 || !valid_size(buf[2], n) {
            return Err(Error::Audit(format!(
                "invalid record header at byte {}",
                cursor.end
            )));
        }
        apply(cursor.end, buf[2], &buf[PREFIX..PREFIX + n]).map_err(|e| {
            let message = match e {
                Error::Audit(message) => message,
                e => e.to_string(),
            };
            Error::Audit(format!(
                "record {ordinal} at byte {} ({message})",
                cursor.end
            ))
        })?;
        cursor.advance(&buf[..size]);
    }
    Ok(cursor)
}

// A separate, empty ownership lock lets auditors open the journal on Windows.
// No state is kept in it. The journal itself is locked only for a mutation.
pub(super) struct Journal {
    file: File,
    owner: File,
    pub cursor: Cursor,
    pub failed: bool,
}

impl Drop for Journal {
    fn drop(&mut self) {
        // A concurrent fork can briefly retain the file description past close.
        let _ = self.owner.unlock();
    }
}

pub(super) fn audit(
    path: &Path,
    binding: &[u8],
    apply: impl FnMut(u64, u8, &[u8]) -> Result<()>,
) -> Result<()> {
    let file = File::open(path)?;
    file.lock_shared()?;
    let len = file.metadata()?.len();
    // Windows exclusive locks deny reads. Keep the shared lock there.
    #[cfg(unix)]
    file.unlock()?;
    scan(BufReader::new(file.take(len)), len, binding, false, apply)?;
    Ok(())
}

impl Journal {
    pub fn open(
        path: &Path,
        binding: &[u8],
        create: bool,
        apply: impl FnMut(u64, u8, &[u8]) -> Result<()>,
    ) -> Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(create)
            .open(path)?;
        // Reject unrelated stores before creating even the ownership lock.
        if !create {
            let mut magic = [0; MAGIC.len()];
            if file.metadata()?.len() < MAGIC.len() as u64 {
                return Err(Error::Schema);
            }
            file.read_exact(&mut magic)?;
            if &magic != MAGIC {
                return Err(Error::Schema);
            }
            file.rewind()?;
        }
        let canonical = path.canonicalize()?;
        let mut lock = canonical.as_os_str().to_owned();
        lock.push(".lock");
        let owner = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock)?;
        owner.try_lock().map_err(io::Error::from)?;
        file.lock()?;
        if create {
            file.write_all(&header(binding))?;
            file.sync_all()?;
            file.rewind()?;
        }
        // Retry the directory barrier if initialization was interrupted after
        // the header was written but before the name was durable.
        sync_parent(canonical.parent().unwrap())?;
        let len = file.metadata()?.len();
        let cursor = scan(BufReader::new(&file), len, binding, true, apply)?;
        if cursor.end != len {
            eprintln!(
                "discarding {} bytes of interrupted append at byte {}",
                len - cursor.end,
                cursor.end
            );
            file.set_len(cursor.end)?;
        }
        // A whole record may have survived a process exit in the page cache.
        file.sync_all()?;
        file.unlock()?;
        Ok(Self {
            file,
            owner,
            cursor,
            failed: false,
        })
    }

    pub fn append_event(&mut self, charge: &Charge, raw: &[u8]) -> Result<()> {
        let mut prefix = [0; EVENT_PREFIX];
        prefix[..CHARGE_SIZE].copy_from_slice(charge);
        prefix[CHARGE_SIZE..].copy_from_slice(&(raw.len() as u32).to_be_bytes());
        self.append(EVENT, &prefix, raw)
    }

    pub fn append(&mut self, tag: u8, first: &[u8], second: &[u8]) -> Result<()> {
        let record = self.cursor.encode(tag, first, second)?;
        self.commit(&record, |file, bytes| {
            file.write_all(bytes)?;
            file.sync_all()
        })
    }

    fn commit(
        &mut self,
        record: &[u8],
        write_sync: impl FnOnce(&mut File, &[u8]) -> io::Result<()>,
    ) -> Result<()> {
        if self.failed {
            return Err(Error::JournalStopped);
        }
        self.failed = true;
        self.file.lock().map_err(Error::JournalCommit)?;
        let result = (|| {
            if self.file.seek(SeekFrom::End(0))? != self.cursor.end {
                return Err(io::Error::other("log length changed"));
            }
            write_sync(&mut self.file, record)
        })();
        result
            .and(self.file.unlock())
            .map_err(Error::JournalCommit)?;
        self.cursor.advance(record);
        self.failed = false;
        Ok(())
    }

    pub fn read_tile(&mut self, frames: &[Frame], hashes: &[Hash]) -> Result<Vec<u8>> {
        let mut out = vec![0; frames.iter().map(|f| f.len).sum()];
        let mut remaining = &mut out[..];
        for (frame, expected) in frames.iter().zip(hashes) {
            let (bytes, rest) = remaining.split_at_mut(frame.len);
            self.file.seek(SeekFrom::Start(frame.offset))?;
            self.file.read_exact(bytes)?;
            let (len, raw) = bytes.split_first_chunk().unwrap();
            if u32::from_be_bytes(*len) as usize != raw.len() || leaf_hash(raw) != *expected {
                return Err(Error::Corrupt);
            }
            remaining = rest;
        }
        Ok(out)
    }
}

fn sync_parent(parent: &Path) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_BACKUP_SEMANTICS allows a writable directory handle.
        opts.write(true).custom_flags(0x0200_0000);
    }
    opts.open(parent)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(bytes: &[u8], repair: bool) -> Result<Cursor> {
        scan(bytes, bytes.len() as u64, b"test", repair, |_, _, _| Ok(()))
    }

    #[test]
    fn every_interrupted_record_and_complete_torn_writes() {
        let mut prefix = header(b"test").to_vec();
        let mut prior = check(&prefix, false).unwrap();
        for (tag, n) in [
            (EVENT, 7233),
            (EVENT, 7306),
            (EVENT, 8874),
            (CHECKPOINT, 4763),
            (COSIGNATURE, 4691),
        ] {
            let record = prior.encode(tag, &vec![3; n], &[]).unwrap();
            let mut data = prefix.clone();
            data.extend_from_slice(&record);
            for cut in prefix.len()..data.len() {
                assert_eq!(check(&data[..cut], true).unwrap(), prior);
            }
            for i in [0, 1, 2, 10, 11, n, n + 74] {
                let at = prefix.len() + i;
                data[at] ^= 128;
                assert_eq!(check(&data, true).unwrap(), prior);
                assert!(check(&data, false).is_err());
                data[at] ^= 128;
            }
            prior.advance(&record);
            assert_eq!(check(&data, true).unwrap(), prior);
            prefix = data;
        }
    }

    #[test]
    fn read_failure_and_damage_before_a_complete_successor_are_fatal() {
        let mut data = header(b"test").to_vec();
        let mut cursor = check(&data, false).unwrap();
        for _ in 0..2 {
            let record = cursor.encode(COSIGNATURE, &[4; 4691], &[]).unwrap();
            cursor.advance(&record);
            data.extend(record);
        }
        for i in [HEADER, HEADER + 1, HEADER + 3, HEADER + 100] {
            data[i] ^= 255;
            assert!(check(&data, true).is_err());
            data[i] ^= 255;
        }
        // Reading fewer bytes than the captured extent is an I/O failure,
        // even when a short physical file would be a recoverable tail.
        let short = &data[..data.len() - 1];
        assert!(matches!(
            scan(short, data.len() as u64, b"test", true, |_, _, _| Ok(())),
            Err(Error::Io(_))
        ));
        for end in 0..HEADER {
            assert!(check(&data[..end], true).is_err());
        }
    }

    #[test]
    fn partial_write_and_uncertain_sync_stop_the_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let open = |create| Journal::open(&path, b"test", create, |_, _, _| Ok(())).unwrap();
        let mut journal = open(true);
        let record = journal.cursor.encode(CHECKPOINT, &[4; 4763], &[]).unwrap();
        for n in [0, 1, 512, record.len() - 1, record.len()] {
            let last = journal.cursor.clone();
            let result = journal.commit(&record, |file, bytes| {
                file.write_all(&bytes[..n])?;
                Err(io::Error::other("injected write or sync failure"))
            });
            assert!(matches!(result, Err(Error::JournalCommit(_))));
            assert_eq!(journal.cursor, last);
            assert!(matches!(
                journal.append(CHECKPOINT, &[4; 4763], &[]),
                Err(Error::JournalStopped)
            ));
            drop(journal);
            journal = open(false);
            let mut expected = last;
            if n == record.len() {
                expected.advance(&record);
            }
            assert_eq!(journal.cursor, expected);
            assert_eq!(journal.file.metadata().unwrap().len(), expected.end);
            drop(journal);
            journal = open(false);
            assert_eq!(journal.cursor, expected);
        }
    }
}
