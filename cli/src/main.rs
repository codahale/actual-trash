//! Command-line interface to Actual Trash.
#![forbid(unsafe_code)]

use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fmt::{self, Display},
    fs::File,
    io::{self, BufRead, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    str::FromStr,
};

use actual_trash::{
    Argon2Params, MAX_MESSAGE_LEN, MAX_PASSPHRASE_LEN, MAX_RECIPIENTS, Passphrase, PublicKey,
    SecretKey,
};
// cargo bolero instruments the CLI executable as well as its test harness.
#[cfg(fuzzing)]
use bolero as _;
use clap::{Args, Parser, Subcommand};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(
    name = "actual-trash",
    version,
    about = "Encrypt and sign files with Actual Trash (experimental)",
    after_help = "Use - for stdin or stdout. Only one input can use stdin.\nFor encrypt and decrypt (without --check), -o is required; use -o - for stdout.\nFor verify, -o requires a filename.\nRun actual-trash <COMMAND> --help for examples."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a secret key protected by a passphrase.
    #[command(after_help = "Example\n  actual-trash keygen -o alice.key")]
    Keygen {
        /// Total Argon2id memory in KiB (32768 to 524288).
        #[arg(long, default_value_t = Argon2Params::default().memory_kib())]
        memory_kib: u32,
        /// Argon2id passes over memory (2 to 8).
        #[arg(long, default_value_t = Argon2Params::default().iterations())]
        iterations: u32,
        /// Argon2id lanes (1 to 16). Lanes are processed serially.
        #[arg(long, default_value_t = Argon2Params::default().lanes())]
        lanes: u32,
        #[command(flatten)]
        password: Password,
        #[command(flatten)]
        output: Output,
    },
    /// Export the public key you can share with others.
    #[command(after_help = "Example\n  actual-trash public-key -i alice.key -o alice.pub")]
    PublicKey {
        #[command(flatten)]
        signer: Signer,
        #[command(flatten)]
        output: Output,
    },
    /// Sign and encrypt a file for one or more recipients.
    #[command(
        after_help = "Example\n  actual-trash encrypt -i alice.key --to-self -r bob.pub -o note.at note.txt"
    )]
    Encrypt {
        #[command(flatten)]
        signer: Signer,
        /// A recipient's public key file. Repeat for each recipient.
        #[arg(short, long, required_unless_present = "to_self", value_name = "FILE")]
        recipient: Vec<PathBuf>,
        /// Include yourself so you can decrypt the file later. Can be used without -r.
        #[arg(long)]
        to_self: bool,
        /// Trailing padding to append: 'padme', 'none', or a number of bytes.
        #[arg(long, default_value_t = Padding::Padme, value_name = "MODE")]
        pad: Padding,
        /// Dummy recipients to append: 'padme', 'none', or a number of dummy recipients.
        #[arg(long, default_value_t = Padding::Padme, value_name = "MODE")]
        pad_recipients: Padding,
        /// Write to a new file or use -o - to stream to stdout. Required.
        #[arg(short, long, value_name = "FILE")]
        output: PathBuf,
        /// File to encrypt or - for stdin.
        #[arg(default_value = "-")]
        input: PathBuf,
    },
    /// Verify the sender's signature and decrypt a file.
    #[command(
        after_help = "Example\n  actual-trash decrypt -i bob.key -s alice.pub -o note.txt note.at"
    )]
    Decrypt(DecryptArgs),
    /// Sign a file without encrypting it.
    #[command(after_help = "Example\n  actual-trash sign -i alice.key -o note.sig note.txt")]
    Sign {
        #[command(flatten)]
        signer: Signer,
        /// Include the file length and tree hashes for incremental and range verification.
        #[arg(long)]
        indexed: bool,
        #[command(flatten)]
        output: Output,
        /// File to sign or - for stdin.
        #[arg(default_value = "-")]
        input: PathBuf,
    },
    /// Check a detached signature on a file.
    #[command(after_help = "Example\n  actual-trash verify -s alice.pub -S note.sig note.txt")]
    Verify(VerifyArgs),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Padding {
    None,
    #[default]
    Padme,
    Count(u64),
}

impl Padding {
    fn apply_bytes(self, minimum: u64) -> u64 {
        match self {
            Self::None => minimum,
            Self::Padme => actual_trash::padme(minimum),
            Self::Count(extra) => minimum.saturating_add(extra),
        }
    }

    fn check_bytes(self) -> Result<()> {
        if let Self::Count(extra) = self
            && extra >= MAX_MESSAGE_LEN
        {
            return Err(actual_trash::Error::InvalidLength.into());
        }
        Ok(())
    }

    fn apply_recipients(self, count: usize) -> Result<usize> {
        let total = match self {
            Self::None => count,
            Self::Padme => actual_trash::padme(count as u64) as usize,
            Self::Count(extra) => usize::try_from(extra)
                .ok()
                .and_then(|n| count.checked_add(n))
                .unwrap_or(usize::MAX),
        };
        if total == 0 || total > MAX_RECIPIENTS {
            return Err(actual_trash::Error::InvalidRecipients.into());
        }
        Ok(total)
    }
}

impl Display for Padding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Padme => f.write_str("padme"),
            Self::Count(n) => write!(f, "{n}"),
        }
    }
}

impl FromStr for Padding {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "none" => Ok(Self::None),
            "padme" => Ok(Self::Padme),
            _ if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
                s.parse::<u64>().map(Self::Count).map_err(|e| e.to_string())
            }
            _ => Err("expected 'none', 'padme', or a non-negative integer".into()),
        }
    }
}

#[derive(Args)]
#[command(group(clap::ArgGroup::new("action").required(true).args(["check", "output"])))]
struct DecryptArgs {
    /// Your secret key file. Repeat to try more keys.
    #[arg(short, long, required = true, value_name = "FILE")]
    identity: Vec<PathBuf>,
    /// Public key of a sender you trust. Repeat to accept more senders.
    #[arg(short, long, required = true, value_name = "FILE")]
    sender: Vec<PathBuf>,
    /// Suppress the matching key paths and file size on success.
    #[arg(short, long)]
    quiet: bool,
    /// Verify the whole message without extracting the file.
    ///
    /// Report the matching key paths and the original file size on stderr.
    #[arg(long, conflicts_with_all = ["offset", "length"])]
    check: bool,
    /// Skip this many bytes from the start of the original file (default 0).
    #[arg(long, value_name = "BYTES")]
    offset: Option<u64>,
    /// Extract this many bytes (default through the end of the original file).
    #[arg(long, value_name = "BYTES")]
    length: Option<u64>,
    #[command(flatten)]
    password: Password,
    /// Write to a new file or use -o - to stream to stdout. Required unless using --check.
    ///
    /// Each chunk is verified before reaching stdout. A later check can still fail.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Encrypted file or - for stdin.
    ///
    /// Using --offset or --length requires seekable input. Only the chunks
    /// containing the requested bytes are verified.
    #[arg(default_value = "-")]
    input: PathBuf,
}

#[derive(Args)]
struct VerifyArgs {
    /// Public key of a signer you trust. Repeat to accept more signers.
    #[arg(short, long, required = true, value_name = "FILE")]
    signer: Vec<PathBuf>,
    /// Flat or indexed signature file.
    #[arg(short = 'S', long, value_name = "FILE")]
    signature: PathBuf,
    /// Start verifying at this byte offset (default 0).
    #[arg(long, value_name = "BYTES")]
    offset: Option<u64>,
    /// Verify this many bytes (default through the end of the file).
    #[arg(long, value_name = "BYTES")]
    length: Option<u64>,
    /// Suppress successful verification messages.
    #[arg(short, long)]
    quiet: bool,
    /// Save a verified copy to a new file. Omit to check without saving. Cannot write to stdout.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Signed file or - for stdin.
    ///
    /// Using --offset or --length requires a seekable file, a seekable
    /// signature, and an indexed signature. Only the leaves containing the
    /// requested bytes are verified.
    #[arg(default_value = "-")]
    input: PathBuf,
}

fn is_stdio(path: &Path) -> bool {
    // Path equality also treats "-/" and "-/." as "-".
    path.as_os_str() == "-"
}

fn check_stdin<'a>(inputs: impl Iterator<Item = &'a PathBuf>) -> Result<()> {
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

fn file_error(path: &Path, source: io::Error) -> io::Error {
    io::Error::new(
        source.kind(),
        FileError {
            path: path.to_owned(),
            source,
        },
    )
}

// Keep the filename attached to I/O failures inside streaming operations.
struct WithPath<'a, T>(&'a Path, T);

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

#[derive(Args)]
struct Output {
    /// Write to a new file or - for stdout. Existing files are never replaced.
    #[arg(short, long, default_value = "-", value_name = "FILE")]
    output: PathBuf,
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

    // Fail before prompting for a passphrase or processing input. Publication
    // still uses persist_noclobber in case the path appears after this check.
    fn check(&self) -> io::Result<()> {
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

    fn write<T, E: Error + 'static>(
        &self,
        f: impl FnOnce(&mut dyn Write) -> std::result::Result<T, E>,
    ) -> Result<T> {
        self.write_with_mode(false, f)
    }

    fn write_private<T, E: Error + 'static>(
        &self,
        f: impl FnOnce(&mut dyn Write) -> std::result::Result<T, E>,
    ) -> Result<T> {
        self.write_with_mode(true, f)
    }

    fn write_with_mode<T, E: Error + 'static>(
        &self,
        private: bool,
        f: impl FnOnce(&mut dyn Write) -> std::result::Result<T, E>,
    ) -> Result<T> {
        if is_stdio(&self.output) {
            let mut out = open_stdout()?;
            let result = f(&mut out)?;
            out.flush()?;
            Ok(result)
        } else {
            self.write_file(private, |file| f(file))
        }
    }

    fn write_file<T, E: Error + 'static>(
        &self,
        private: bool,
        f: impl FnOnce(&mut WithPath<'_, &mut File>) -> std::result::Result<T, E>,
    ) -> Result<T> {
        let path = &self.output;
        #[cfg(unix)]
        let mut tmp = {
            use std::os::unix::fs::PermissionsExt;
            let mut builder = tempfile::Builder::new();
            if !private {
                // open(2) masks 0o666 with the process umask; private files keep tempfile's 0o600.
                builder.permissions(std::fs::Permissions::from_mode(0o666));
            }
            builder.tempfile_in(self.parent_dir())
        }
        .map_err(|e| file_error(path, e))?;
        #[cfg(not(unix))]
        let mut tmp = {
            let _ = private;
            tempfile::NamedTempFile::new_in(self.parent_dir())
        }
        .map_err(|e| file_error(path, e))?;
        let result = f(&mut WithPath(path, tmp.as_file_mut()))?;
        // Surface deferred write errors before publishing the file.
        tmp.as_file().sync_data().map_err(|e| file_error(path, e))?;
        tmp.persist_noclobber(path)
            .map_err(|e| file_error(path, e.error))?;
        Ok(result)
    }
}

#[derive(Args)]
struct Password {
    /// Read the passphrase from a file for all secret keys. Otherwise prompt for each key.
    ///
    /// The file may contain up to 4 KiB of raw UTF-8, excluding one optional
    /// trailing LF or CRLF. Embedded newlines are preserved; no Unicode
    /// normalization is performed.
    #[arg(long, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
}

fn parse_passphrase_bytes(path: &Path, bytes: &mut Zeroizing<Vec<u8>>) -> Result<Passphrase> {
    if bytes.len() > MAX_PASSPHRASE_LEN + 2 {
        return Err(format!("{path:?}: passphrase exceeds 4 KiB").into());
    }
    if bytes.ends_with(b"\r\n") {
        let new_len = bytes.len() - 2;
        bytes.truncate(new_len);
    } else if bytes.ends_with(b"\n") {
        bytes.pop();
    }
    if bytes.len() > MAX_PASSPHRASE_LEN {
        return Err(format!("{path:?}: passphrase exceeds 4 KiB").into());
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| format!("{path:?}: passphrase must be valid UTF-8"))?;
    Passphrase::new(text).map_err(|e| format!("{path:?}: {e}").into())
}

fn passphrase_matches(expected: &Passphrase, confirm: &str) -> bool {
    Passphrase::new(confirm).is_ok_and(|pw| pw == *expected)
}

fn prompt_error(err: io::Error) -> Box<dyn Error> {
    format!(
        "could not read passphrase from terminal: {err} (use --passphrase-file when no terminal is attached)"
    )
    .into()
}

impl Password {
    fn read_file(&self) -> Result<Option<Passphrase>> {
        let Some(path) = &self.passphrase_file else {
            return Ok(None);
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE_LEN + 3));
        // Read up to MAX_PASSPHRASE_LEN + 2 (for trailing CRLF) plus 1 sentinel byte.
        open_input(path)?
            .take((MAX_PASSPHRASE_LEN + 3) as u64)
            .read_to_end(&mut bytes)?;
        Ok(Some(parse_passphrase_bytes(path, &mut bytes)?))
    }

    fn prompt_raw(prompt: &str) -> Result<Zeroizing<String>> {
        rpassword::prompt_password(prompt)
            .map(Zeroizing::new)
            .map_err(prompt_error)
    }

    fn prompt(prompt: &str) -> Result<Passphrase> {
        let text = Self::prompt_raw(prompt)?;
        Ok(Passphrase::new(&text)?)
    }

    fn read(&self) -> Result<Passphrase> {
        match self.read_file()? {
            Some(pw) => Ok(pw),
            None => Self::prompt("Passphrase: "),
        }
    }

    fn read_new(&self) -> Result<Passphrase> {
        if let Some(pw) = self.read_file()? {
            return Ok(pw);
        }
        let pw = Self::prompt("New passphrase: ")?;
        let confirm = Self::prompt_raw("Confirm passphrase: ")?;
        if !passphrase_matches(&pw, &confirm) {
            return Err("passphrases do not match".into());
        }
        Ok(pw)
    }
}

#[derive(Args)]
struct Signer {
    /// Your secret key file.
    #[arg(short, long, value_name = "FILE")]
    identity: PathBuf,
    #[command(flatten)]
    password: Password,
}

impl Signer {
    fn inputs(&self) -> impl Iterator<Item = &PathBuf> {
        [&self.identity]
            .into_iter()
            .chain(&self.password.passphrase_file)
    }

    fn unlock(&self) -> Result<SecretKey> {
        let encoded = read_encrypted_key(&self.identity)?;
        let pw = self.password.read()?;
        unlock_key(&self.identity, &encoded, &pw)
    }
}

fn open_input(path: &Path) -> Result<Box<dyn Read + '_>> {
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

fn open_input_file(path: &Path, range: bool) -> Result<WithPath<'_, File>> {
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
    // On Windows, querying the current position can succeed on a pipe.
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

fn read_bytes(path: &Path, limit: usize) -> Result<Vec<u8>> {
    // Read one extra byte so oversized inputs fail decoding.
    let max_read = limit + 1;
    let mut buf = Vec::with_capacity(max_read);
    open_input(path)?
        .take(max_read as u64)
        .read_to_end(&mut buf)?;
    Ok(buf)
}

fn read_public_keys(paths: &[PathBuf]) -> Result<Vec<PublicKey>> {
    paths
        .iter()
        .map(|path| {
            let encoded = read_bytes(path, PublicKey::ENCODED_LEN + 1)?;
            PublicKey::decode(&encoded).map_err(|_| format!("{path:?}: invalid public key").into())
        })
        .collect()
}

fn read_recipients(paths: &[PathBuf], to_self: bool) -> Result<Vec<PublicKey>> {
    if paths.len() + usize::from(to_self) > MAX_RECIPIENTS {
        return Err(format!("at most {MAX_RECIPIENTS} recipients are allowed").into());
    }
    let keys = read_public_keys(paths)?;
    let mut seen = HashMap::new();
    for (key, path) in keys.iter().zip(paths) {
        if let Some(first) = seen.insert(key, path) {
            return Err(format!("{path:?} and {first:?} contain the same recipient key").into());
        }
    }
    Ok(keys)
}

fn read_encrypted_key(path: &Path) -> Result<Vec<u8>> {
    let mut encoded = read_bytes(path, SecretKey::ENCRYPTED_LEN + 1)?;
    SecretKey::encrypted_params(&encoded).map_err(|_| {
        format!("{path:?}: could not unlock secret key. Check the key file and passphrase")
    })?;
    if encoded.ends_with(b"\n") {
        encoded.pop();
    }
    Ok(encoded)
}

fn unlock_key(path: &Path, encoded: &[u8], passphrase: &Passphrase) -> Result<SecretKey> {
    SecretKey::decrypt(encoded, passphrase).map_err(|err| match err {
        actual_trash::Error::InvalidKey => {
            format!("{path:?}: could not unlock secret key. Check the key file and passphrase")
                .into()
        }
        _ => format!("{path:?}: {err}").into(),
    })
}

fn unlock_identities<'a>(
    paths: &'a [PathBuf],
    password: &Password,
) -> Result<(Vec<&'a Path>, Vec<SecretKey>)> {
    let mut unique_encoded = Vec::with_capacity(paths.len());
    let mut seen_encoded = HashSet::with_capacity(paths.len());
    for path in paths {
        let key = read_encrypted_key(path)?;
        if seen_encoded.insert(key.clone()) {
            unique_encoded.push((path.as_path(), key));
        }
    }
    let shared = password.read_file()?;
    let mut kept_paths = Vec::with_capacity(unique_encoded.len());
    let mut keys = Vec::with_capacity(unique_encoded.len());
    let mut seen_public = HashSet::with_capacity(unique_encoded.len());
    for (path, key) in unique_encoded {
        let pw = match &shared {
            Some(pw) => pw,
            None => &Password::prompt(&format!("Passphrase for {path:?}: "))?,
        };
        let unlocked = unlock_key(path, &key, pw)?;
        if seen_public.insert(unlocked.public_key()) {
            kept_paths.push(path);
            keys.push(unlocked);
        }
    }
    Ok((kept_paths, keys))
}

// File reports bad descriptors that stdio treats as EOF or successful writes.
// Duplicating a stream also preserves its offset. Keep Rust's UTF-16 handling
// for Windows consoles.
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

/// Print a message, ignoring failure. The exit status reports the outcome.
fn diagnostic(message: impl Display) {
    let _ = writeln!(io::stderr(), "{message}");
}

fn key_path<'a, 'k>(
    paths: impl IntoIterator<Item = &'a Path>,
    keys: impl IntoIterator<Item = &'k PublicKey>,
    matched: &PublicKey,
) -> &'a Path {
    paths
        .into_iter()
        .zip(keys)
        .find_map(|(path, key)| (key == matched).then_some(path))
        .unwrap()
}

impl VerifyArgs {
    fn verify_to<T>(
        output: Option<Output>,
        verify: impl FnOnce(&mut dyn Write) -> std::result::Result<T, actual_trash::Error>,
    ) -> Result<T> {
        match output {
            Some(output) => output.write(verify),
            None => Ok(verify(&mut io::sink())?),
        }
    }

    fn run(self) -> Result<()> {
        check_stdin(self.signer.iter().chain([&self.signature, &self.input]))?;
        let output = self.output.map(|output| Output { output });
        if let Some(out) = &output {
            if is_stdio(&out.output) {
                return Err(
                    "use verify -o FILE to save a copy or omit -o to check without saving".into(),
                );
            }
            out.check()?;
        }
        let signers = read_public_keys(&self.signer)?;
        let range = self.offset.is_some() || self.length.is_some();
        let matched = if range {
            let signature = open_input_file(&self.signature, true)?;
            let body = open_input_file(&self.input, true)?;
            Self::verify_to(output, |out| {
                actual_trash::verify_range(
                    &signers,
                    body,
                    signature,
                    self.offset.unwrap_or(0),
                    self.length,
                    out,
                )
            })?
        } else {
            let signature = io::BufReader::new(open_input(&self.signature)?);
            let body = open_input(&self.input)?;
            Self::verify_to(output, |out| {
                actual_trash::verify_reader(&signers, body, signature, out)
            })?
        };
        if self.quiet {
            return Ok(());
        }
        let path = key_path(self.signer.iter().map(PathBuf::as_path), &signers, matched);
        if range {
            diagnostic(format_args!("Verified requested range with {path:?}"));
        } else {
            diagnostic(format_args!("Verified signature with {path:?}"));
        }
        Ok(())
    }
}

impl DecryptArgs {
    fn run(self) -> Result<()> {
        check_stdin(
            self.identity
                .iter()
                .chain(&self.sender)
                .chain(&self.password.passphrase_file)
                .chain([&self.input]),
        )?;
        let output = self.output.map(|output| Output { output });
        if let Some(out) = &output {
            out.check()?;
        }
        let range = self.offset.is_some() || self.length.is_some();
        let (matched, original_size, senders, identity_paths, identities) = if range {
            let file = open_input_file(&self.input, true)?;
            let senders = read_public_keys(&self.sender)?;
            let (identity_paths, identities) = unlock_identities(&self.identity, &self.password)?;
            let (matched, reader) = actual_trash::decrypt_reader(&identities, &senders, file)?;
            Self::copy_range(
                reader,
                self.offset.unwrap_or(0),
                self.length,
                output.unwrap(),
            )?;
            (matched, None, senders, identity_paths, identities)
        } else {
            let file = open_input(&self.input)?;
            let senders = read_public_keys(&self.sender)?;
            let (identity_paths, identities) = unlock_identities(&self.identity, &self.password)?;
            match output {
                None => {
                    let result = actual_trash::authenticate(&identities, &senders, file)?;
                    (
                        result.identities,
                        Some(result.payload_len),
                        senders,
                        identity_paths,
                        identities,
                    )
                }
                Some(output) => {
                    let staged = !is_stdio(&output.output);
                    let mut limited = file.take(actual_trash::MAX_MESSAGE_LEN + 1);
                    let matched = match output.write(|out| {
                        actual_trash::decrypt(&identities, &senders, &mut limited, out)
                    }) {
                        Ok(matched) => matched,
                        Err(err) => {
                            // Staged decryption releases nothing on error, so drain any unread
                            // tail up to MAX_MESSAGE_LEN + 1 before reporting rejection (§6.2).
                            if staged
                                && err.downcast_ref::<actual_trash::Error>().is_some_and(|e| {
                                    matches!(e, actual_trash::Error::InvalidMessage)
                                })
                            {
                                io::copy(&mut limited, &mut io::sink())?;
                            }
                            return Err(err);
                        }
                    };
                    (matched, None, senders, identity_paths, identities)
                }
            }
        };
        if self.quiet {
            return Ok(());
        }
        let from = key_path(
            self.sender.iter().map(PathBuf::as_path),
            &senders,
            &matched.sender,
        );
        let to = key_path(
            identity_paths,
            identities.iter().map(AsRef::as_ref),
            &matched.recipient,
        );
        let verified = if range { "requested range" } else { "message" };
        diagnostic(format_args!("Verified {verified} from {from:?} for {to:?}"));
        if let Some(size) = original_size {
            let unit = if size == 1 { "byte" } else { "bytes" };
            diagnostic(format_args!("Original file size: {size} {unit}"));
        }
        Ok(())
    }

    fn validate_range_bounds(
        file_size: u64,
        offset: u64,
        length: Option<u64>,
    ) -> std::result::Result<u64, actual_trash::Error> {
        let remaining = file_size
            .checked_sub(offset)
            .ok_or(actual_trash::Error::InvalidMessage)?;
        let length = length.unwrap_or(remaining);
        if length > remaining {
            return Err(actual_trash::Error::InvalidMessage);
        }
        Ok(length)
    }

    fn copy_range(
        mut reader: actual_trash::DecryptReader<impl Read + Seek>,
        offset: u64,
        length: Option<u64>,
        output: Output,
    ) -> Result<()> {
        let length = Self::validate_range_bounds(reader.payload_len(), offset, length)?;
        reader.seek(SeekFrom::Start(offset))?;
        output.write(|out| {
            let mut range = reader.take(length);
            loop {
                let bytes = match range.fill_buf() {
                    Ok([]) => break,
                    Ok(bytes) => bytes,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                let n = bytes.len();
                out.write_all(bytes)?;
                range.consume(n);
            }
            Ok(())
        })
    }
}

fn run(command: Command) -> Result<()> {
    match command {
        Command::Keygen {
            memory_kib,
            iterations,
            lanes,
            password,
            output,
        } => {
            let params = Argon2Params::new(memory_kib, iterations, lanes)?;
            output.check()?;
            let pw = password.read_new()?;
            let key = SecretKey::generate()?.encrypt_with_params(&pw, params)?;
            output.write_private(|out| writeln!(out, "{key}"))
        }
        Command::PublicKey { signer, output } => {
            check_stdin(signer.inputs())?;
            output.check()?;
            let pk = signer.unlock()?.public_key();
            output.write(|out| writeln!(out, "{pk}"))
        }
        Command::Encrypt {
            signer,
            recipient,
            to_self,
            pad,
            pad_recipients,
            output,
            input,
        } => {
            check_stdin(signer.inputs().chain(&recipient).chain([&input]))?;
            pad.check_bytes()?;
            let padded_recipients =
                pad_recipients.apply_recipients(recipient.len() + usize::from(to_self))?;
            let output = Output { output };
            output.check()?;
            let mut recipients = read_recipients(&recipient, to_self)?;
            let body = open_input(&input)?;
            let sk = signer.unlock()?;
            if to_self {
                if let Some(i) = recipients.iter().position(|pk| pk == sk.as_ref()) {
                    return Err(format!(
                        "--to-self already includes the recipient key in {:?}",
                        recipient[i]
                    )
                    .into());
                }
                recipients.push(sk.public_key());
            }
            output.write(|out| {
                actual_trash::encrypt_with_padding(
                    &sk,
                    &recipients,
                    padded_recipients,
                    |len| pad.apply_bytes(len),
                    body,
                    out,
                )
            })
        }
        Command::Decrypt(args) => args.run(),
        Command::Sign {
            signer,
            indexed,
            output,
            input,
        } => {
            check_stdin(signer.inputs().chain([&input]))?;
            output.check()?;
            let body = open_input(&input)?;
            let key = signer.unlock()?;
            if indexed {
                let scratch = tempfile::spooled_tempfile(128 * 1024);
                output.write(|out| key.sign_indexed(body, scratch, io::BufWriter::new(out)))
            } else {
                let sig = key.sign(body)?;
                output.write(|out| out.write_all(&sig))
            }
        }
        Command::Verify(args) => args.run(),
    }
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            diagnostic(format_args!("actual-trash: {err}"));
            ExitCode::FAILURE
        }
    }
}

#[test]
fn padding_mode_parsing_and_bounds() {
    assert_eq!("none".parse::<Padding>(), Ok(Padding::None));
    assert_eq!("padme".parse::<Padding>(), Ok(Padding::Padme));
    assert_eq!("0".parse::<Padding>(), Ok(Padding::Count(0)));
    assert_eq!("4096".parse::<Padding>(), Ok(Padding::Count(4096)));
    assert_eq!(
        u64::MAX.to_string().parse::<Padding>(),
        Ok(Padding::Count(u64::MAX))
    );
    assert_eq!(Padding::None.to_string(), "none");
    assert_eq!(Padding::Padme.to_string(), "padme");
    assert_eq!(Padding::Count(123).to_string(), "123");

    for bad in [
        "",
        "NONE",
        "Padme",
        "-1",
        "+1",
        "10k",
        "18446744073709551616",
    ] {
        assert!(bad.parse::<Padding>().is_err(), "{bad:?}");
    }

    assert_eq!(Padding::None.apply_bytes(6954), 6954);
    assert_eq!(Padding::Padme.apply_bytes(6954), 7168);
    assert_eq!(Padding::Count(0).apply_bytes(6954), 6954);
    assert_eq!(Padding::Count(100).apply_bytes(6954), 7054);
    assert_eq!(Padding::Count(u64::MAX).apply_bytes(6954), u64::MAX);

    Padding::None.check_bytes().unwrap();
    Padding::Padme.check_bytes().unwrap();
    Padding::Count(0).check_bytes().unwrap();
    Padding::Count(MAX_MESSAGE_LEN - 1).check_bytes().unwrap();
    assert!(Padding::Count(MAX_MESSAGE_LEN).check_bytes().is_err());
    assert!(Padding::Count(u64::MAX).check_bytes().is_err());

    assert_eq!(Padding::None.apply_recipients(9).unwrap(), 9);
    assert_eq!(Padding::Padme.apply_recipients(1).unwrap(), 1);
    assert_eq!(Padding::Padme.apply_recipients(7).unwrap(), 7);
    assert_eq!(Padding::Padme.apply_recipients(8).unwrap(), 8);
    assert_eq!(Padding::Padme.apply_recipients(9).unwrap(), 10);
    assert_eq!(Padding::Padme.apply_recipients(1023).unwrap(), 1024);
    assert_eq!(Padding::Padme.apply_recipients(1024).unwrap(), 1024);
    assert_eq!(Padding::Count(0).apply_recipients(1).unwrap(), 1);
    assert_eq!(Padding::Count(3).apply_recipients(1).unwrap(), 4);
    assert_eq!(Padding::Count(1023).apply_recipients(1).unwrap(), 1024);
    assert!(Padding::None.apply_recipients(0).is_err());
    assert!(Padding::None.apply_recipients(1025).is_err());
    assert!(Padding::Padme.apply_recipients(1025).is_err());
    assert!(Padding::Count(1024).apply_recipients(1).is_err());
    assert!(Padding::Count(1023).apply_recipients(2).is_err());
    assert!(Padding::Count(u64::MAX).apply_recipients(1).is_err());
}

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

#[test]
fn passphrase_confirmation_treats_invalid_confirm_as_mismatch() {
    let expected = Passphrase::new("correct").unwrap();
    assert!(passphrase_matches(&expected, "correct"));
    assert!(!passphrase_matches(&expected, "wrong"));
    assert!(!passphrase_matches(&expected, ""));
    assert!(!passphrase_matches(&expected, "\u{feff}correct"));
    assert!(!passphrase_matches(
        &expected,
        &"a".repeat(MAX_PASSPHRASE_LEN + 1)
    ));
}

#[test]
fn prompt_error_mentions_passphrase_file() {
    let err = prompt_error(io::Error::from_raw_os_error(6));
    let message = err.to_string();
    assert!(message.contains("--passphrase-file"), "{message}");
    assert!(message.contains("terminal"), "{message}");
}

#[test]
fn unlock_identities_deduplicates_duplicate_keys() {
    let dir = tempfile::tempdir().unwrap();
    let pw_path = dir.path().join("pw");
    std::fs::write(&pw_path, "secret\n").unwrap();
    let pw = Passphrase::new("secret").unwrap();
    let params = Argon2Params::new(32768, 2, 1).unwrap();

    let key_a = SecretKey::from_seed(&[1; 64]).unwrap();
    let key_b = SecretKey::from_seed(&[2; 64]).unwrap();
    let stored_a1 = key_a.encrypt_with_params(&pw, params).unwrap();
    let stored_a2 = key_a.encrypt_with_params(&pw, params).unwrap();
    let stored_b = key_b.encrypt_with_params(&pw, params).unwrap();

    let path_a1 = dir.path().join("a1.key");
    let path_a1_nl = dir.path().join("a1_nl.key");
    let path_a2 = dir.path().join("a2.key");
    let path_b = dir.path().join("b.key");
    std::fs::write(&path_a1, &stored_a1).unwrap();
    std::fs::write(&path_a1_nl, format!("{stored_a1}\n")).unwrap();
    std::fs::write(&path_a2, &stored_a2).unwrap();
    std::fs::write(&path_b, &stored_b).unwrap();

    let password = Password {
        passphrase_file: Some(pw_path),
    };
    let paths = [path_a1.clone(), path_a1_nl, path_a2, path_b.clone()];
    let (kept_paths, keys) = unlock_identities(&paths, &password).unwrap();
    assert_eq!(kept_paths, vec![path_a1.as_path(), path_b.as_path()]);
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].public_key(), key_a.public_key());
    assert_eq!(keys[1].public_key(), key_b.public_key());
}

#[cfg(test)]
#[path = "../../tests/support/short_cases.rs"]
mod short_cases;

#[cfg(test)]
mod properties {
    use super::*;
    use bolero::{ValueGenerator, one_of, one_value_of, produce, produce_with};
    use short_cases::short_cases;

    fn check_passphrase_model(raw: &[u8]) {
        let mut buf = Zeroizing::new(raw.to_vec());
        let res = parse_passphrase_bytes(Path::new("pw"), &mut buf);

        let expected_ok = if raw.len() > MAX_PASSPHRASE_LEN + 2 {
            false
        } else {
            let trimmed = raw
                .strip_suffix(b"\r\n")
                .or_else(|| raw.strip_suffix(b"\n"))
                .unwrap_or(raw);
            !trimmed.is_empty()
                && trimmed.len() <= MAX_PASSPHRASE_LEN
                && std::str::from_utf8(trimmed).is_ok_and(|s| !s.starts_with('\u{feff}'))
        };
        assert_eq!(res.is_ok(), expected_ok, "raw len={}", raw.len());
        match res {
            Ok(pw) => {
                let trimmed = raw
                    .strip_suffix(b"\r\n")
                    .or_else(|| raw.strip_suffix(b"\n"))
                    .unwrap_or(raw);
                let direct = Passphrase::new(std::str::from_utf8(trimmed).unwrap()).unwrap();
                assert_eq!(pw, direct);
            }
            Err(err) => {
                let msg = err.to_string();
                assert!(msg.starts_with("\"pw\": "), "missing path prefix: {msg}");
            }
        }
    }

    fn unit_inputs() -> impl ValueGenerator<Output = (u8, u8, u8, u64, u64, Option<u64>, Vec<u8>)> {
        let bound = || {
            one_of((
                one_value_of([0u64, 1, 9, 10, 11, u64::MAX - 1, u64::MAX]),
                produce::<u64>(),
            ))
        };
        (
            0u8..6,
            0u8..6,
            produce::<u8>(),
            bound(),
            bound(),
            one_of((one_value_of([None]), bound().map_gen(Some))),
            produce_with::<Vec<u8>>().len(0..=32),
        )
    }

    #[test]
    fn short_inputs_cover_cli_unit_rules() {
        let cases = short_cases::<4, _>((0u8..6, 0u8..6, produce::<u8>()));
        for mode in 0u8..6 {
            assert!(
                cases.iter().any(|&(m, ..)| m == mode),
                "missing mode {mode}"
            );
            assert!(
                cases.iter().any(|&(_, s, _)| s == mode),
                "missing suffix {mode}"
            );
        }
    }

    #[test]
    fn passphrase_stdin_and_range_rules() {
        const SUFFIXES: [&[u8]; 6] = [b"", b"\n", b"\r", b"\r\n", b"\r\r\n", b"\n\n"];
        const PATHS: [&str; 6] = ["-", "-/", "-/.", "file", "", "--"];

        bolero::check!()
            .with_iterations(64)
            .with_generator(unit_inputs())
            .cloned()
            .for_each(
                |(mode, suffix_i, path_mask, file_size, offset, length, raw)| {
                    // 1. Passphrase file parsing rules (raw UTF-8, BOM, CRLF/LF stripping, 4 KiB cap).
                    let suffix = SUFFIXES[usize::from(suffix_i)];
                    let candidate: Vec<u8> = match mode {
                        0 => raw.clone(),
                        1 => {
                            let mut v = vec![b'a'; MAX_PASSPHRASE_LEN.saturating_sub(1)];
                            v.extend_from_slice(suffix);
                            v
                        }
                        2 => {
                            let mut v = vec![b'a'; MAX_PASSPHRASE_LEN];
                            v.extend_from_slice(suffix);
                            v
                        }
                        3 => {
                            let mut v = vec![b'a'; MAX_PASSPHRASE_LEN + 1];
                            v.extend_from_slice(suffix);
                            v
                        }
                        4 => {
                            let mut v = b"\xef\xbb\xbf".to_vec();
                            v.extend_from_slice(&raw);
                            v.extend_from_slice(suffix);
                            v
                        }
                        _ => {
                            let mut v = raw.clone();
                            v.extend_from_slice(suffix);
                            v
                        }
                    };
                    check_passphrase_model(&candidate);

                    // 2. Single-stdin conflict detection: only literal "-" counts as stdin.
                    let paths: Vec<PathBuf> = (0..4)
                        .map(|i| {
                            let idx = usize::from((path_mask >> (i * 2)) & 3);
                            let p = if i == 3 && (mode & 1) == 1 {
                                PATHS[4 + (idx % 2)]
                            } else {
                                PATHS[idx]
                            };
                            PathBuf::from(p)
                        })
                        .collect();
                    let dash_count = paths.iter().filter(|p| p.as_os_str() == "-").count();
                    assert_eq!(check_stdin(paths.iter()).is_ok(), dash_count <= 1);

                    // 3. Decrypt range bounds validation (overflow-safe, opaque rejection).
                    let res = DecryptArgs::validate_range_bounds(file_size, offset, length);
                    let expected = file_size.checked_sub(offset).and_then(|rem| {
                        let len = length.unwrap_or(rem);
                        (len <= rem).then_some(len)
                    });
                    match (res, expected) {
                        (Ok(got), Some(want)) => assert_eq!(got, want),
                        (Err(actual_trash::Error::InvalidMessage), None) => {}
                        (got, want) => panic!("mismatch: got={got:?}, want={want:?}"),
                    }
                },
            );
    }
}
