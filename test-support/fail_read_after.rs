#![allow(dead_code)]

use std::cell::Cell;
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::rc::Rc;

// Fail once after the specified number of bytes, counting across seeks.
pub struct FailReadAfter<'a> {
    input: Cursor<&'a [u8]>,
    remaining: Rc<Cell<usize>>,
}

impl<'a> FailReadAfter<'a> {
    pub fn new(bytes: &'a [u8], after: usize) -> Self {
        let (reader, arm) = Self::controlled(bytes);
        arm(after);
        reader
    }

    // The caller can arm a fresh failure after handing off the reader.
    pub fn controlled(bytes: &'a [u8]) -> (Self, impl Fn(usize)) {
        let remaining = Rc::new(Cell::new(usize::MAX));
        let reader = Self {
            input: Cursor::new(bytes),
            remaining: remaining.clone(),
        };
        (reader, move |after| remaining.set(after))
    }
}

impl Read for FailReadAfter<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.remaining.get();
        if remaining == 0 && !buf.is_empty() {
            self.remaining.set(usize::MAX);
            return Err(io::Error::other("read failed"));
        }
        let limit = remaining.min(buf.len());
        let n = self.input.read(&mut buf[..limit])?;
        self.remaining.set(remaining - n);
        Ok(n)
    }
}

impl Seek for FailReadAfter<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.input.seek(pos)
    }
}
