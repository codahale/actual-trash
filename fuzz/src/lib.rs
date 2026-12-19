#![forbid(unsafe_code)]

use std::io::{self, Read, Seek, SeekFrom, Write};

pub fn run<F: Fn(&[u8]) + std::panic::RefUnwindSafe>(setup: impl FnOnce() -> F, _warmup: &[u8]) {
    #[cfg(fuzzing)]
    {
        // Avoid forking a multithreaded process, and warm up before measuring coverage.
        rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .use_current_thread()
            .build_global()
            .unwrap();
        let check = setup();
        check(_warmup);
        afl::fuzz!(|input: &[u8]| {
            check(input);
        });
    }
    #[cfg(not(fuzzing))]
    {
        let mut input = Vec::new();
        io::stdin().take(64).read_to_end(&mut input).unwrap();
        setup()(&input);
    }
}

pub fn replay(target: &str, check: impl Fn(&[u8])) {
    let mut entries = std::fs::read_dir(format!("corpus/{target}"))
        .unwrap()
        .peekable();
    assert!(entries.peek().is_some(), "empty corpus for {target}");
    for entry in entries {
        let path = entry.unwrap().path();
        eprintln!("Replaying {}", path.display());
        check(&std::fs::read(path).unwrap());
    }
}

// Zero simulates Interrupted. The final step always makes progress.
pub struct Scheduled<T> {
    inner: T,
    steps: std::iter::Cycle<std::array::IntoIter<usize, 3>>,
}

impl<T> Scheduled<T> {
    pub fn new(inner: T, steps: [usize; 3]) -> Self {
        assert_ne!(steps[2], 0);
        Self {
            inner,
            steps: steps.into_iter().cycle(),
        }
    }

    fn next(&mut self, len: usize) -> io::Result<usize> {
        match self.steps.next().unwrap() {
            0 => Err(io::ErrorKind::Interrupted.into()),
            n => Ok(n.min(len)),
        }
    }
}

impl<T: Read> Read for Scheduled<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.next(buf.len())?;
        self.inner.read(&mut buf[..n])
    }
}

impl<T: Seek> Seek for Scheduled<T> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

impl<T: Write> Write for Scheduled<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.next(buf.len())?;
        self.inner.write(&buf[..n])
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
