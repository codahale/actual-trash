#![allow(dead_code)]

use std::io::{self, Read, Seek, SeekFrom, Write};

pub enum Fault {
    Read(io::ErrorKind),
    Write(usize), // Bytes to accept before failing.
    Seek(usize),  // Zero-based call to fail.
    Flush,
}

#[derive(Default)]
pub struct Fail<T> {
    pub inner: T,
    fault: Option<Fault>,
    pub seeks: usize,
}

impl<T> Fail<T> {
    pub fn new(inner: T, fault: Fault) -> Self {
        Self {
            inner,
            fault: Some(fault),
            seeks: 0,
        }
    }
}

impl<T: Read> Read for Fail<T> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if let Some(Fault::Read(kind)) = self.fault {
            return Err(io::Error::from(kind));
        }
        self.inner.read(bytes)
    }
}

impl<T: Write> Write for Fail<T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(Fault::Write(remaining)) = &mut self.fault else {
            return self.inner.write(bytes);
        };
        if *remaining == 0 {
            return Err(io::Error::other("write failed"));
        }
        let n = self.inner.write(&bytes[..bytes.len().min(*remaining)])?;
        *remaining -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if matches!(self.fault, Some(Fault::Flush)) {
            return Err(io::Error::other("flush failed"));
        }
        self.inner.flush()
    }
}

impl<T: Seek> Seek for Fail<T> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let call = self.seeks;
        self.seeks += 1;
        if matches!(self.fault, Some(Fault::Seek(at)) if at == call) {
            return Err(io::Error::other("seek failed"));
        }
        self.inner.seek(pos)
    }
}
