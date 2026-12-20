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

use actual_trash::{
    Argon2Params, MAX_RECIPIENTS, Passphrase, PublicKey, SIGNATURE_SIZE, SecretKey,
};
use clap::{Args, Parser, Subcommand};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(
    name = "actual-trash",
    version,
    about = "Encrypt and sign files with Actual Trash (experimental)",
    after_help = "Use - for stdin or stdout. Only one input may use stdin.\nRun actual-trash <COMMAND> --help for examples."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate an encrypted secret key.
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
    /// Derive a public key from an encrypted secret key.
    #[command(after_help = "Example\n  actual-trash public-key -i alice.key -o alice.pub")]
    PublicKey {
        #[command(flatten)]
        signer: Signer,
        #[command(flatten)]
        output: Output,
    },
    /// Sign and encrypt for recipients specified by -r, --to-self or both.
    #[command(
        after_help = "Example\n  actual-trash encrypt -i alice.key --to-self -r bob.pub -o note.at note.txt"
    )]
    Encrypt {
        #[command(flatten)]
        signer: Signer,
        /// Recipient public key. Repeat for each recipient.
        #[arg(short, long, required_unless_present = "to_self", value_name = "FILE")]
        recipient: Vec<PathBuf>,
        /// Include the sender as a recipient. May be used without -r.
        #[arg(long)]
        to_self: bool,
        #[command(flatten)]
        output: Output,
        /// Plaintext file or - for stdin. Pipes are accepted.
        #[arg(default_value = "-")]
        input: PathBuf,
    },
    /// Authenticate and decrypt a message from an acceptable sender.
    #[command(
        after_help = "Example\n  actual-trash decrypt -i bob.key -s alice.pub -o note.txt note.at"
    )]
    Decrypt(DecryptArgs),
    /// Create a detached signature.
    #[command(after_help = "Example\n  actual-trash sign -i alice.key -o note.sig note.txt")]
    Sign {
        #[command(flatten)]
        signer: Signer,
        #[command(flatten)]
        output: Output,
        /// File to sign or - for stdin.
        #[arg(default_value = "-")]
        input: PathBuf,
    },
    /// Check detached signatures against one or more public keys.
    #[command(after_help = "Example\n  actual-trash verify -s alice.pub -S note.sig note.txt")]
    Verify(VerifyArgs),
}

#[derive(Args)]
struct DecryptArgs {
    /// Encrypted recipient secret key. Repeat for additional identities.
    #[arg(short, long, required = true, value_name = "FILE")]
    identity: Vec<PathBuf>,
    /// Acceptable sender public key. Repeat to accept more senders.
    #[arg(short, long, required = true, value_name = "FILE")]
    sender: Vec<PathBuf>,
    /// Suppress successful authentication and payload size messages.
    #[arg(short, long)]
    quiet: bool,
    /// Authenticate and report the identities and payload size without decrypting.
    #[arg(long, conflicts_with_all = ["output", "offset", "length"])]
    check: bool,
    /// Start at this plaintext offset (default 0). Verify only the requested range.
    #[arg(long, value_name = "BYTES")]
    offset: Option<u64>,
    /// Extract and verify this many bytes (default through the end of the payload).
    #[arg(long, value_name = "BYTES")]
    length: Option<u64>,
    #[command(flatten)]
    password: Password,
    #[command(flatten)]
    output: Output,
    /// Ciphertext file or - for stdin. Only range reads require a seekable file.
    #[arg(default_value = "-")]
    input: PathBuf,
}

#[derive(Args)]
struct VerifyArgs {
    /// Acceptable signer public key. Repeat to accept more signers.
    #[arg(short, long, required = true, value_name = "FILE")]
    signer: Vec<PathBuf>,
    /// Detached signature. Repeat for additional signatures.
    #[arg(short = 'S', long, required = true, value_name = "FILE")]
    signature: Vec<PathBuf>,
    /// Require N distinct signers. Defaults to the number of signatures.
    #[arg(long, value_name = "N")]
    threshold: Option<usize>,
    /// Suppress successful verification messages.
    #[arg(short, long)]
    quiet: bool,
    /// Publish a verified copy to a new named file. Omit to verify without saving.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Signed file or - for stdin.
    #[arg(default_value = "-")]
    input: PathBuf,
}

fn check_stdin<'a>(inputs: impl Iterator<Item = &'a PathBuf>) -> Result<()> {
    if inputs
        .filter(|path| *path == Path::new("-"))
        .nth(1)
        .is_some()
    {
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
        if path == Path::new("-") {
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
        if self.output == Path::new("-") {
            let mut out = io::stdout().lock();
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

    fn encrypt(&self, sender: &SecretKey, recipients: &[PublicKey], body: impl Read) -> Result<()> {
        if self.output != Path::new("-") {
            return self.write_file(|out| actual_trash::encrypt(sender, recipients, body, out));
        }
        // stdout may be a pipe. Stage only the ciphertext until the manifest is complete.
        let mut file = tempfile::tempfile()?;
        actual_trash::encrypt(sender, recipients, body, &mut file)?;
        file.rewind()?;
        self.write(|out| io::copy(&mut file, out))?;
        Ok(())
    }
}

#[derive(Args)]
struct Password {
    /// Read the first line for all keys, or prompt per key if omitted.
    /// Passphrases are normalized to Unicode 18.0.0 NFC.
    #[arg(long, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
}

impl Password {
    fn read_file(&self) -> Result<Option<Passphrase>> {
        let Some(path) = &self.passphrase_file else {
            return Ok(None);
        };
        let mut text = Zeroizing::new(String::new());
        BufReader::new(open_input(path)?).read_line(&mut text)?;
        if text.ends_with('\n') {
            text.pop();
        }
        if text.ends_with('\r') {
            text.pop();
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
            return Err("passphrases differ".into());
        }
        Ok(pw)
    }
}

#[derive(Args)]
struct Signer {
    /// Encrypted secret key.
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
    if path == Path::new("-") {
        Ok(Box::new(io::stdin().lock()))
    } else {
        Ok(Box::new(WithPath(path, open_file(path)?)))
    }
}

fn open_message_input(path: &Path, range: bool) -> Result<WithPath<'_, File>> {
    let mut file = if path == Path::new("-") {
        stdin_file().map_err(|e| file_error(path, e))?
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
        return Err(format!("{path:?}: range decryption requires a seekable input file").into());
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

fn read_signature(path: &Path) -> Result<[u8; SIGNATURE_SIZE]> {
    read_bytes(path, SIGNATURE_SIZE)?
        .try_into()
        .map_err(|_| format!("{path:?}: expected a {SIGNATURE_SIZE}-byte signature").into())
}

fn read_public_keys(paths: &[PathBuf]) -> Result<Vec<PublicKey>> {
    paths
        .iter()
        .map(|path| {
            let encoded = read_bytes(path, PublicKey::ENCODED_LEN + 1)?;
            PublicKey::decode(&encoded).map_err(|e| format!("{path:?}: {e}").into())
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
            return Err(format!("{path:?} duplicates recipient {first:?}").into());
        }
    }
    Ok(keys)
}

fn read_encrypted_key(path: &Path) -> Result<Vec<u8>> {
    read_bytes(path, SecretKey::ENCRYPTED_LEN + 1)
}

fn unlock_key(path: &Path, encoded: &[u8], passphrase: &Passphrase) -> Result<SecretKey> {
    SecretKey::decrypt(encoded, passphrase).map_err(|e| format!("{path:?}: {e}").into())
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

// Duplicating stdin preserves the offset set by the caller, unlike reopening it.
fn stdin_file() -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        io::stdin().as_fd().try_clone_to_owned().map(File::from)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        io::stdin().as_handle().try_clone_to_owned().map(File::from)
    }
    #[cfg(not(any(unix, windows)))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "range decryption requires a seekable input file",
    ))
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
    fn run(self) -> Result<()> {
        check_stdin(
            self.signer
                .iter()
                .chain(&self.signature)
                .chain([&self.input]),
        )?;
        let output = self.output.map(|output| Output { output });
        if let Some(out) = &output {
            if out.output == Path::new("-") {
                return Err("verify requires a named output file".into());
            }
            out.check()?;
        }
        let threshold = self.threshold.unwrap_or(self.signature.len());
        if threshold == 0 {
            return Err("threshold must be positive".into());
        }
        for (kind, count) in [
            ("signature", self.signature.len()),
            ("signer", self.signer.len()),
        ] {
            if threshold > count {
                return Err(format!("threshold {threshold} exceeds {kind} count ({count})").into());
            }
        }
        let signers = read_public_keys(&self.signer)?;
        if threshold > 1 {
            let distinct = signers.iter().collect::<HashSet<_>>().len();
            if threshold > distinct {
                return Err(format!(
                    "threshold {threshold} exceeds distinct signer count ({distinct})"
                )
                .into());
            }
        }
        let signatures = self
            .signature
            .iter()
            .map(|path| read_signature(path))
            .collect::<Result<Vec<_>>>()?;
        let body = open_input(&self.input)?;
        let verify = |out: &mut dyn Write| {
            actual_trash::verify_many_with_staging(&signers, body, &signatures, threshold, out)
        };
        let matched = match output {
            Some(output) => output.write(verify)?,
            None => verify(&mut io::sink())?,
        };
        if self.quiet {
            return Ok(());
        }
        for pk in matched {
            let path = key_path(&self.signer, &signers, pk);
            diagnostic(format_args!("Verified signature from {path:?}"));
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
        self.output.check()?;
        let range = self.offset.is_some() || self.length.is_some();
        let file = open_message_input(&self.input, range)?;
        let senders = read_public_keys(&self.sender)?;
        let identities = unlock_identities(&self.identity, &self.password)?;
        let (matched, checked_length) = if self.check {
            let result = actual_trash::authenticate(&identities, &senders, file)?;
            (result.identities, Some(result.payload_len))
        } else if range {
            let (matched, reader) = actual_trash::decrypt_reader(&identities, &senders, file)?;
            self.copy_range(reader)?;
            (matched, None)
        } else {
            let matched = self
                .output
                .write(|out| actual_trash::decrypt(&identities, &senders, file, out))?;
            (matched, None)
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
        if range {
            diagnostic(format_args!("Authenticated range from {from:?} for {to:?}"));
        } else {
            diagnostic(format_args!("Authenticated {from:?} for {to:?}"));
        }
        if let Some(length) = checked_length {
            diagnostic(format_args!("Payload: {length} bytes"));
        }
        Ok(())
    }

    fn copy_range(&self, mut reader: actual_trash::DecryptReader<impl Read + Seek>) -> Result<()> {
        let offset = self.offset.unwrap_or(0);
        let remaining = reader
            .payload_len()
            .checked_sub(offset)
            .ok_or("offset exceeds payload length")?;
        let length = self.length.unwrap_or(remaining);
        if length > remaining {
            return Err("range exceeds payload length".into());
        }
        reader.seek(SeekFrom::Start(offset))?;
        self.output.write(|out| {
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
            output.check()?;
            let mut recipients = read_recipients(&recipient, to_self)?;
            let body = open_input(&input)?;
            let sk = signer.unlock()?;
            if to_self {
                if let Some(i) = recipients.iter().position(|pk| pk == sk.as_ref()) {
                    return Err(format!("--to-self duplicates recipient {:?}", recipient[i]).into());
                }
                recipients.push(sk.public_key());
            }
            output.encrypt(&sk, &recipients, body)
        }
        Command::Decrypt(args) => args.run(),
        Command::Sign {
            signer,
            output,
            input,
        } => {
            check_stdin(signer.inputs().chain([&input]))?;
            output.check()?;
            let body = open_input(&input)?;
            let sig = signer.unlock()?.sign(body)?;
            output.write(|out| out.write_all(&sig))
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
