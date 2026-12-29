use crate::{Error, Result};
use std::{
    fs::File,
    io::{self, BufReader, BufWriter, IsTerminal, Read, Seek, Write},
    path::Path,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub(crate) fn pipe(path: &Path) -> bool {
    path == Path::new("-")
}

pub(crate) fn input(path: &Path) -> Result<Box<dyn Read>> {
    if pipe(path) {
        Ok(Box::new(io::stdin().lock()))
    } else {
        Ok(Box::new(BufReader::new(File::open(path)?)))
    }
}

pub(crate) fn seekable(path: &Path) -> Result<File> {
    if pipe(path) {
        return Err(Error::usage("ranges require seekable file paths"));
    }
    Ok(File::open(path)?)
}

pub(crate) fn seed(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let mut input = input(path)?;
    let mut seed = Zeroizing::new([0; 32]);
    input
        .read_exact(&mut *seed)
        .map_err(|_| Error::usage("expected a raw 32-byte signing seed"))?;
    if input.read(&mut [0])? != 0 {
        return Err(Error::usage("expected a raw 32-byte signing seed"));
    }
    Ok(seed)
}

/// Files become visible only on success. Stage ranges sent to pipes as a
/// later leaf can fail verification after an earlier leaf has been released.
pub(crate) fn output<T>(
    path: &Path,
    stage_pipe: bool,
    write: impl FnOnce(&mut dyn Write) -> Result<T>,
) -> Result<T> {
    if pipe(path) {
        if io::stdout().is_terminal() {
            return Err(Error::usage(
                "refusing binary or sensitive output to a terminal, use --output",
            ));
        }
        let mut out = BufWriter::new(io::stdout().lock());
        let result = if stage_pipe {
            let mut pending = tempfile::tempfile()?;
            let result = write(&mut pending)?;
            pending.rewind()?;
            io::copy(&mut pending, &mut out)?;
            result
        } else {
            write(&mut out)?
        };
        out.flush()?;
        return Ok(result);
    }
    if path.try_exists()? {
        return Err(Error::local("output already exists"));
    }
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut pending = NamedTempFile::new_in(dir)?;
    let result = {
        let mut writer = BufWriter::new(pending.as_file_mut());
        let result = write(&mut writer)?;
        writer.flush()?;
        result
    };
    pending.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(result)
}
