use std::io::{self, Cursor, Read, Seek, SeekFrom};

// Fail once, counting bytes across seeks so the error can occur on either pass.
pub struct FailReadAfter<'a>(pub Cursor<&'a [u8]>, pub usize);

impl Read for FailReadAfter<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1 == 0 && !buf.is_empty() {
            self.1 = usize::MAX;
            return Err(io::Error::other("read failed"));
        }
        let limit = self.1.min(buf.len());
        let n = self.0.read(&mut buf[..limit])?;
        self.1 -= n;
        Ok(n)
    }
}

impl Seek for FailReadAfter<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
}
