//! Standard stream handling, path-annotated I/O, and atomic file output.
use std::{
    error::Error,
    fmt::{self, Display},
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use crate::{Result, args::Output};

pub(crate) fn is_stdio(path: &Path) -> bool {
    path.as_os_str() == "-"
}

pub(crate) fn check_stdin<'a>(inputs: impl Iterator<Item = &'a PathBuf>) -> Result<()> {
    if inputs.filter(|path| is_stdio(path)).nth(1).is_some() {
        return Err("only one input can use stdin".into());
    }
    Ok(())
}

#[derive(Debug)]
struct FileError {
    path: PathBuf,
    source: io::Error,
}

impl Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.path, self.source)
    }
}

impl Error for FileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}

pub(crate) fn file_error(path: &Path, source: io::Error) -> io::Error {
    io::Error::new(
        source.kind(),
        FileError {
            path: path.to_owned(),
            source,
        },
    )
}

pub(crate) struct WithPath<'a, T>(&'a Path, T);

impl<T: Read> Read for WithPath<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.1.read(buf).map_err(|e| file_error(self.0, e))
    }
}

impl<T: Seek> Seek for WithPath<'_, T> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.1.seek(pos).map_err(|e| file_error(self.0, e))
    }
}

impl<T: Write> Write for WithPath<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.1.write(buf).map_err(|e| file_error(self.0, e))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.1.flush().map_err(|e| file_error(self.0, e))
    }
}

fn open_file(path: &Path) -> io::Result<File> {
    File::open(path).map_err(|e| file_error(path, e))
}

fn has_file_name(path: &Path) -> bool {
    if path.file_name().is_none() {
        return false;
    }
    let bytes = path.as_os_str().as_encoded_bytes();
    let is_sep = |b: u8| std::path::is_separator(char::from(b));
    if bytes.last().is_some_and(|&b| is_sep(b)) {
        return false;
    }
    if bytes.len() >= 2 && bytes[bytes.len() - 1] == b'.' && is_sep(bytes[bytes.len() - 2]) {
        return false;
    }
    true
}

impl Output {
    fn parent_dir(&self) -> &Path {
        self.output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    }

    pub(crate) fn check(&self) -> io::Result<()> {
        let path = &self.output;
        if is_stdio(path) {
            return Ok(());
        }
        if path.as_os_str().is_empty() {
            return Err(file_error(path, io::ErrorKind::InvalidInput.into()));
        }
        match path.symlink_metadata() {
            Ok(_) => return Err(file_error(path, io::ErrorKind::AlreadyExists.into())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(file_error(path, e)),
        }
        if !has_file_name(path) {
            return Err(file_error(
                path,
                io::Error::new(io::ErrorKind::InvalidInput, "output path must name a file"),
            ));
        }
        match self.parent_dir().metadata() {
            Ok(meta) if meta.is_dir() => Ok(()),
            Ok(_) => Err(file_error(path, io::ErrorKind::NotADirectory.into())),
            Err(e) => Err(file_error(path, e)),
        }
    }

    pub(crate) fn write<T, E: Error + 'static>(
        &self,
        f: impl FnOnce(&mut dyn Write) -> std::result::Result<T, E>,
    ) -> Result<T> {
        if is_stdio(&self.output) {
            let mut out = open_stdout()?;
            let result = f(&mut out)?;
            out.flush()?;
            Ok(result)
        } else {
            self.write_file(|file| f(file))
        }
    }

    fn write_file<T, E: Error + 'static>(
        &self,
        f: impl FnOnce(&mut WithPath<'_, &mut File>) -> std::result::Result<T, E>,
    ) -> Result<T> {
        let path = &self.output;
        // Stage in an owner-only (0600 on Unix) temp file so unverified or
        // partially written bytes are never readable by other local users.
        let mut tmp =
            tempfile::NamedTempFile::new_in(self.parent_dir()).map_err(|e| file_error(path, e))?;
        let result = f(&mut WithPath(path, tmp.as_file_mut()))?;
        tmp.as_file().sync_data().map_err(|e| file_error(path, e))?;
        #[cfg(unix)]
        let mode = default_file_mode(self.parent_dir()).map_err(|e| file_error(path, e))?;
        let file = tmp
            .persist_noclobber(path)
            .map_err(|e| file_error(path, e.error))?;
        #[cfg(unix)]
        if mode != 0o600 {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(mode))
                .map_err(|e| file_error(path, e))?;
        }
        #[cfg(not(unix))]
        let _ = file;
        Ok(result)
    }
}

/// Determine the process's effective `0o666 & !umask` file mode without using
/// `unsafe` by creating an empty probe file in `dir`.
#[cfg(unix)]
fn default_file_mode(dir: &Path) -> io::Result<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mut builder = tempfile::Builder::new();
    builder.permissions(std::fs::Permissions::from_mode(0o666));
    let probe = builder.tempfile_in(dir)?;
    Ok(probe.as_file().metadata()?.permissions().mode() & 0o777)
}

#[cfg(unix)]
fn duplicate(stream: impl std::os::fd::AsFd) -> io::Result<File> {
    stream.as_fd().try_clone_to_owned().map(File::from)
}

#[cfg(windows)]
fn duplicate(stream: impl std::os::windows::io::AsHandle) -> io::Result<File> {
    stream.as_handle().try_clone_to_owned().map(File::from)
}

#[cfg(not(any(unix, windows)))]
fn duplicate(_: io::Stdin) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}

fn open_stdout() -> io::Result<Box<dyn Write>> {
    #[cfg(windows)]
    if winapi_util::console::mode(io::stdout()).is_ok() {
        return Ok(Box::new(io::stdout().lock()));
    }
    #[cfg(any(unix, windows))]
    return Ok(Box::new(duplicate(io::stdout())?));
    #[cfg(not(any(unix, windows)))]
    Ok(Box::new(io::stdout().lock()))
}

pub(crate) fn open_input(path: &Path) -> Result<Box<dyn Read + '_>> {
    #[cfg(windows)]
    if is_stdio(path) && winapi_util::console::mode(io::stdin()).is_ok() {
        return Ok(Box::new(io::stdin().lock()));
    }
    #[cfg(not(any(unix, windows)))]
    if is_stdio(path) {
        return Ok(Box::new(io::stdin().lock()));
    }
    Ok(Box::new(open_input_file(path, false)?))
}

pub(crate) fn open_input_file(path: &Path, range: bool) -> Result<WithPath<'_, File>> {
    let mut file = if is_stdio(path) {
        duplicate(io::stdin()).map_err(|e| file_error(path, e))?
    } else {
        open_file(path)?
    };
    if file.metadata().is_ok_and(|meta| meta.is_dir()) {
        return Err(file_error(path, io::ErrorKind::IsADirectory.into()).into());
    }
    if !range {
        return Ok(WithPath(path, file));
    }
    #[cfg(windows)]
    let is_pipe = winapi_util::file::typ(&file)
        .map_err(|e| file_error(path, e))?
        .is_pipe();
    #[cfg(not(windows))]
    let is_pipe = false;
    if is_pipe || file.stream_position().is_err() {
        return Err(
            format!("{path:?}: --offset and --length require a seekable input file").into(),
        );
    }
    Ok(WithPath(path, file))
}

pub(crate) fn read_bytes(path: &Path, limit: usize) -> Result<Vec<u8>> {
    // Read one extra byte so oversized inputs fail decoding.
    let max_read = limit + 1;
    let mut buf = Vec::with_capacity(max_read.min(64 * 1024));
    open_input(path)?
        .take(max_read as u64)
        .read_to_end(&mut buf)?;
    Ok(buf)
}

pub(crate) fn diagnostic(message: impl Display) {
    let _ = writeln!(io::stderr(), "{message}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_error_preserves_the_os_error() {
        let original = io::Error::from_raw_os_error(2);
        let kind = original.kind();
        let error = file_error(Path::new("input"), original);
        assert_eq!(error.kind(), kind);
        let source = error.source().unwrap().downcast_ref::<io::Error>().unwrap();
        assert_eq!(source.raw_os_error(), Some(2));
    }

    #[test]
    fn output_created_after_check_is_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let output = Output {
            output: dir.path().join("out"),
        };
        output.check().unwrap();
        let result = output.write(|out| {
            out.write_all(b"new")?;
            std::fs::write(&output.output, b"keep")
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read(&output.output).unwrap(), b"keep");
    }

    #[test]
    fn output_check_rejects_directory_like_paths() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        for bad in [
            PathBuf::new(),
            base.join("missing/"),
            base.join("missing/."),
            base.join("missing/.."),
            base.join("a/b/"),
        ] {
            let output = Output { output: bad };
            assert!(output.check().is_err(), "{:?}", output.output);
        }
        #[cfg(windows)]
        {
            let output = Output {
                output: PathBuf::from(format!("{}\\missing\\", base.display())),
            };
            assert!(output.check().is_err());
        }
        for ok in [base.join("out"), base.join(".hidden"), base.join("name.")] {
            let output = Output { output: ok };
            output.check().unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn staging_file_is_owner_only_until_persisted() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let reference = dir.path().join("ref");
        let expected_mode = File::create(&reference)
            .unwrap()
            .metadata()
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        std::fs::remove_file(&reference).unwrap();

        let output = Output {
            output: dir.path().join("out"),
        };
        let mut saw_staged = false;
        output
            .write(|out| -> io::Result<()> {
                out.write_all(b"verified payload")?;
                let entries: Vec<_> = std::fs::read_dir(dir.path())?
                    .map(|e| e.unwrap().path())
                    .collect();
                assert_eq!(entries.len(), 1);
                let mode = std::fs::metadata(&entries[0])?.permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
                saw_staged = true;
                Ok(())
            })
            .unwrap();
        assert!(saw_staged);
        let final_mode = std::fs::metadata(&output.output)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(final_mode, expected_mode);

        // Failing write keeps the staging file at 0600 and removes it on error.
        let failed = Output {
            output: dir.path().join("failed"),
        };
        let err = failed.write(|out| -> io::Result<()> {
            out.write_all(b"unverified")?;
            for entry in std::fs::read_dir(dir.path())? {
                let path = entry?.path();
                if path != output.output {
                    let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
                    assert_eq!(mode, 0o600);
                }
            }
            Err(io::Error::other("verification failed"))
        });
        assert!(err.is_err());
        assert!(!failed.output.exists());
    }
}
