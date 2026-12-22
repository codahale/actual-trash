//! Command-line interface to Actual Trash.
#![forbid(unsafe_code)]

use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fmt::{self, Display},
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use actual_trash::{Argon2Params, MAX_RECIPIENTS, Passphrase, PublicKey, SecretKey};
// cargo bolero instruments the CLI executable as well as its test harness.
#[cfg(fuzzing)]
use bolero as _;
use clap::{Args, Parser, Subcommand};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(
    name = "actual-trash",
    version,
    about = "Encrypt and sign files with Actual Trash (experimental)",
    after_help = "Use - for stdin or stdout. Only one input can use stdin.\nFor encrypt and verify, -o requires a filename.\nRun actual-trash <COMMAND> --help for examples."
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
        /// Total Argon2id memory in KiB (8192 to 2097152).
        #[arg(long, default_value_t = Argon2Params::default().memory_kib())]
        memory_kib: u32,
        /// Argon2id passes over memory (1 to 16).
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
        /// Write to a new file. Cannot write to stdout because encryption requires seekable output.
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
    /// Check one or more detached signatures on a file.
    #[command(after_help = "Example\n  actual-trash verify -s alice.pub -S note.sig note.txt")]
    Verify(VerifyArgs),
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
    /// Flat or indexed signature file. Repeat for additional signatures.
    #[arg(short = 'S', long, required = true, value_name = "FILE")]
    signature: Vec<PathBuf>,
    /// Require signatures from N distinct keys. Defaults to the number of signature files.
    #[arg(long, value_name = "N")]
    threshold: Option<usize>,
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
    /// Using --offset or --length requires a seekable file and seekable
    /// signatures. Only indexed signatures count. Only the chunks containing
    /// the requested bytes are verified.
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

impl Output {
    // Fail before prompting for a passphrase or processing input. Publication
    // still uses persist_noclobber in case the path appears after this check.
    fn check(&self) -> io::Result<()> {
        let path = &self.output;
        if is_stdio(path) {
            return Ok(());
        }
        match path.symlink_metadata() {
            Ok(_) => Err(file_error(path, io::ErrorKind::AlreadyExists.into())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(file_error(path, e)),
        }
    }

    fn write<T, E: Error + 'static>(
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
        let mut tmp = NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))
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
    /// Use the first line for all secret keys. Otherwise prompt for each key.
    ///
    /// The first line may contain up to 64 KiB of UTF-8, excluding the line
    /// ending, before normalization to Unicode 18.0.0 NFC.
    #[arg(long, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
}

impl Password {
    fn read_file(&self) -> Result<Option<Passphrase>> {
        const LIMIT: usize = 64 * 1024;
        let Some(path) = &self.passphrase_file else {
            return Ok(None);
        };
        let mut text = Zeroizing::new(String::new());
        // Allow a full line plus CRLF without reading an unbounded line.
        let input = open_input(path)?.take((LIMIT + 2) as u64);
        BufReader::new(input).read_line(&mut text)?;
        if text.ends_with('\n') {
            text.pop();
        }
        if text.ends_with('\r') {
            text.pop();
        }
        if text.len() > LIMIT {
            return Err(format!("{path:?}: passphrase exceeds 64 KiB").into());
        }
        Ok(Some(Passphrase::new(&text)?))
    }

    fn prompt(prompt: &str) -> Result<Passphrase> {
        let text = Zeroizing::new(rpassword::prompt_password(prompt)?);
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
        if pw != Self::prompt("Confirm passphrase: ")? {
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
    #[allow(
        clippy::mutable_key_type,
        reason = "PublicKey only mutates its digest cache"
    )]
    let mut seen = HashMap::new();
    for (key, path) in keys.iter().zip(paths) {
        if let Some(first) = seen.insert(key, path) {
            return Err(format!("{path:?} and {first:?} contain the same recipient key").into());
        }
    }
    Ok(keys)
}

fn read_encrypted_key(path: &Path) -> Result<Vec<u8>> {
    read_bytes(path, SecretKey::ENCRYPTED_LEN + 1)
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

fn unlock_identities(paths: &[PathBuf], password: &Password) -> Result<Vec<SecretKey>> {
    let encoded = paths
        .iter()
        .map(|path| read_encrypted_key(path))
        .collect::<Result<Vec<_>>>()?;
    let shared = password.read_file()?;
    paths
        .iter()
        .zip(encoded)
        .map(|(path, key)| {
            let pw = match &shared {
                Some(pw) => pw,
                None => &Password::prompt(&format!("Passphrase for {path:?}: "))?,
            };
            unlock_key(path, &key, pw)
        })
        .collect()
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
    paths: &'a [PathBuf],
    keys: impl IntoIterator<Item = &'k PublicKey>,
    matched: &PublicKey,
) -> &'a Path {
    paths
        .iter()
        .zip(keys)
        .find_map(|(path, key)| (key == matched).then_some(path.as_path()))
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
        check_stdin(
            self.signer
                .iter()
                .chain(&self.signature)
                .chain([&self.input]),
        )?;
        let output = self.output.map(|output| Output { output });
        if let Some(out) = &output {
            if is_stdio(&out.output) {
                return Err(
                    "use verify -o FILE to save a copy or omit -o to check without saving".into(),
                );
            }
            out.check()?;
        }
        let threshold = self.threshold.unwrap_or(self.signature.len());
        if threshold == 0 {
            return Err("--threshold must be at least 1".into());
        }
        for (kind, count) in [
            ("signature files (-S)", self.signature.len()),
            ("signer keys (-s)", self.signer.len()),
        ] {
            if threshold > count {
                return Err(format!("need at least {threshold} {kind}, got {count}").into());
            }
        }
        let signers = read_public_keys(&self.signer)?;
        if threshold > 1 {
            let distinct = signers.iter().collect::<HashSet<_>>().len();
            if threshold > distinct {
                return Err(format!(
                    "need {threshold} distinct signer keys, got {distinct} after removing duplicates"
                )
                .into());
            }
        }
        let range = self.offset.is_some() || self.length.is_some();
        let matched = if range {
            let mut signatures = self
                .signature
                .iter()
                .map(|path| open_input_file(path, true))
                .collect::<Result<Vec<_>>>()?;
            let body = open_input_file(&self.input, true)?;
            Self::verify_to(output, |out| {
                actual_trash::verify_range(
                    &signers,
                    body,
                    &mut signatures,
                    threshold,
                    self.offset.unwrap_or(0),
                    self.length,
                    out,
                )
            })?
        } else {
            let mut signatures = self
                .signature
                .iter()
                .map(|path| open_input(path))
                .collect::<Result<Vec<_>>>()?;
            let body = open_input(&self.input)?;
            Self::verify_to(output, |out| {
                actual_trash::verify_readers(&signers, body, &mut signatures, threshold, out)
            })?
        };
        if self.quiet {
            return Ok(());
        }
        for pk in matched {
            let path = key_path(&self.signer, &signers, pk);
            if range {
                diagnostic(format_args!("Verified requested range with {path:?}"));
            } else {
                diagnostic(format_args!("Verified signature with {path:?}"));
            }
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
        let file = open_input_file(&self.input, range)?;
        let senders = read_public_keys(&self.sender)?;
        let identities = unlock_identities(&self.identity, &self.password)?;
        let (matched, original_size) = match output {
            None => {
                let result = actual_trash::authenticate(&identities, &senders, file)?;
                (result.identities, Some(result.payload_len))
            }
            Some(output) if range => {
                let (matched, reader) = actual_trash::decrypt_reader(&identities, &senders, file)?;
                Self::copy_range(reader, self.offset.unwrap_or(0), self.length, output)?;
                (matched, None)
            }
            Some(output) => {
                let matched =
                    output.write(|out| actual_trash::decrypt(&identities, &senders, file, out))?;
                (matched, None)
            }
        };
        if self.quiet {
            return Ok(());
        }
        let from = key_path(&self.sender, &senders, &matched.sender);
        let to = key_path(
            &self.identity,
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

    fn copy_range(
        mut reader: actual_trash::DecryptReader<impl Read + Seek>,
        offset: u64,
        length: Option<u64>,
        output: Output,
    ) -> Result<()> {
        let file_size = reader.payload_len();
        let remaining = file_size.checked_sub(offset).ok_or_else(|| {
            format!("--offset {offset} is past the end of the original file (maximum {file_size})")
        })?;
        let length = length.unwrap_or(remaining);
        if length > remaining {
            return Err(format!(
                "--length {length} is too large at offset {offset} (maximum {remaining})"
            )
            .into());
        }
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
            output.write(|out| writeln!(out, "{key}"))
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
            output,
            input,
        } => {
            check_stdin(signer.inputs().chain(&recipient).chain([&input]))?;
            if is_stdio(&output) {
                return Err("encrypt requires a filename for -o".into());
            }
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
            output.write_file(|out| actual_trash::encrypt(&sk, &recipients, body, out))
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
                output.write(|out| key.sign_indexed(body, scratch, out))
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
