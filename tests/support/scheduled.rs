#![allow(dead_code)]

use std::io::{self, Read, Seek, SeekFrom, Write};

// Zero simulates Interrupted. Each cycle must make progress.
pub struct Scheduled<'a, T> {
    inner: T,
    steps: std::iter::Cycle<std::slice::Iter<'a, usize>>,
}

impl<'a, T> Scheduled<'a, T> {
    pub fn new(inner: T, schedule: &'a [usize]) -> Self {
        assert!(schedule.iter().any(|&step| step > 0));
        Self {
            inner,
            steps: schedule.iter().cycle(),
        }
    }

    fn next(&mut self, len: usize) -> io::Result<usize> {
        match *self.steps.next().unwrap() {
            0 => Err(io::ErrorKind::Interrupted.into()),
            limit => Ok(len.min(limit)),
        }
    }
}

impl<T: Read> Read for Scheduled<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.next(buf.len())?;
        self.inner.read(&mut buf[..n])
    }
}

impl<T: Seek> Seek for Scheduled<'_, T> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

impl<T: Write> Write for Scheduled<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.next(buf.len())?;
        self.inner.write(&buf[..n])
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
