//! Command-line interface to Actual Trash v1.
#![forbid(unsafe_code)]

use std::{
    fmt::Display,
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use actual_trash::{Passphrase, PublicKey, SIGNATURE_SIZE, SecretKey};
use clap::{Args, Parser, Subcommand};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(
    version,
    about = "Encrypt and sign files with Actual Trash v1 (experimental)",
    after_help = "Use - for stdin or stdout."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate an encrypted secret key.
    Keygen {
        #[command(flatten)]
        password: Password,
        #[command(flatten)]
        output: Output,
    },
    /// Derive a public key from an encrypted secret key.
    PublicKey {
        #[command(flatten)]
        signer: Signer,
        #[command(flatten)]
        output: Output,
    },
    /// Sign and encrypt for one or more recipients.
    Encrypt {
        #[command(flatten)]
        signer: Signer,
        /// Recipient public key. Repeat for each recipient.
        #[arg(short, long, required = true, value_name = "FILE")]
        recipient: Vec<PathBuf>,
        #[command(flatten)]
        output: Output,
        #[arg(default_value = "-")]
        input: PathBuf,
    },
    /// Authenticate and decrypt a message from an acceptable sender.
    Decrypt {
        /// Encrypted recipient secret key. Repeat for additional identities.
        #[arg(short, long, required = true, value_name = "FILE")]
        identity: Vec<PathBuf>,
        /// Acceptable sender public key. Repeat to accept more senders.
        #[arg(short, long, required = true, value_name = "FILE")]
        sender: Vec<PathBuf>,
        #[command(flatten)]
        password: Password,
        #[command(flatten)]
        output: Output,
        #[arg(default_value = "-")]
        input: PathBuf,
    },
    /// Create a detached signature.
    Sign {
        #[command(flatten)]
        signer: Signer,
        #[command(flatten)]
        output: Output,
        #[arg(default_value = "-")]
        input: PathBuf,
    },
    /// Check a detached signature against one or more public keys.
    Verify {
        /// Acceptable signer public key. Repeat to accept more signers.
        #[arg(short, long, required = true, value_name = "FILE")]
        signer: Vec<PathBuf>,
        /// Detached signature.
        #[arg(short = 'S', long, value_name = "FILE")]
        signature: PathBuf,
        #[arg(default_value = "-")]
        input: PathBuf,
    },
}

impl Command {
    fn inputs(&self) -> Vec<&PathBuf> {
        match self {
            Self::Keygen { password, .. } => password.passphrase_file.iter().collect(),
            Self::PublicKey { signer, .. } => signer.inputs().collect(),
            Self::Encrypt {
                signer,
                recipient,
                input,
                ..
            } => signer.inputs().chain(recipient).chain([input]).collect(),
            Self::Decrypt {
                identity,
                sender,
                password,
                input,
                ..
            } => identity
                .iter()
                .chain(sender)
                .chain(&password.passphrase_file)
                .chain([input])
                .collect(),
            Self::Sign { signer, input, .. } => signer.inputs().chain([input]).collect(),
            Self::Verify {
                signer,
                signature,
                input,
            } => signer.iter().chain([signature, input]).collect(),
        }
    }
}

fn file_error(path: &Path, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{path:?}: {error}"))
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
    /// Write to a new file. Existing files are never replaced.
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

    fn write<T>(&self, f: impl FnOnce(&mut dyn Write) -> Result<T>) -> Result<T> {
        if self.output == Path::new("-") {
            let mut out = io::stdout().lock();
            let result = f(&mut out)?;
            out.flush()?;
            Ok(result)
        } else {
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
}

#[derive(Args)]
struct Password {
    /// Read the first line for all keys, or prompt per key if omitted.
    /// Passphrases are normalized to Unicode 18.0.0 NFC.
    #[arg(long, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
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
}

const STDIN_CONFLICT: &str = "only one input can use stdin";

#[derive(Default)]
struct Inputs {
    used_stdin: bool,
}

impl Inputs {
    fn open<'a>(&mut self, path: &'a Path) -> Result<Box<dyn Read + 'a>> {
        if path != Path::new("-") {
            return Ok(Box::new(WithPath(path, open_file(path)?)));
        }
        if self.used_stdin {
            return Err(STDIN_CONFLICT.into());
        }
        self.used_stdin = true;
        Ok(Box::new(io::stdin().lock()))
    }

    fn bytes(&mut self, path: &Path, limit: usize) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        // Read one extra byte so oversized inputs fail decoding.
        self.open(path)?
            .take(limit as u64 + 1)
            .read_to_end(&mut buf)?;
        Ok(buf)
    }

    fn public_keys(&mut self, paths: &[PathBuf]) -> Result<Vec<PublicKey>> {
        paths
            .iter()
            .map(|path| {
                Ok(PublicKey::decode(
                    &self.bytes(path, PublicKey::ENCODED_LEN + 1)?,
                )?)
            })
            .collect()
    }

    fn password(&mut self, source: &Password, prompt: &str) -> Result<Passphrase> {
        let text = if let Some(path) = &source.passphrase_file {
            let mut text = Zeroizing::new(String::new());
            BufReader::new(self.open(path)?).read_line(&mut text)?;
            if text.ends_with('\n') {
                text.pop();
            }
            if text.ends_with('\r') {
                text.pop();
            }
            text
        } else {
            Zeroizing::new(rpassword::prompt_password(prompt)?)
        };
        Ok(Passphrase::new(&text)?)
    }

    fn unlock(&mut self, path: &Path, passphrase: &Passphrase) -> Result<SecretKey> {
        let encoded = self.bytes(path, SecretKey::ENCRYPTED_LEN + 1)?;
        Ok(SecretKey::decrypt(&encoded, passphrase)?)
    }

    fn signer(&mut self, signer: &Signer) -> Result<SecretKey> {
        let pw = self.password(&signer.password, "Passphrase: ")?;
        self.unlock(&signer.identity, &pw)
    }

    fn identities(&mut self, paths: &[PathBuf], password: &Password) -> Result<Vec<SecretKey>> {
        if password.passphrase_file.is_some() {
            let pw = self.password(password, "")?;
            paths.iter().map(|path| self.unlock(path, &pw)).collect()
        } else {
            paths
                .iter()
                .map(|path| {
                    let pw = self.password(password, &format!("Passphrase for {path:?}: "))?;
                    self.unlock(path, &pw)
                })
                .collect()
        }
    }
}

// Duplicating stdin preserves the offset set by the caller, unlike reopening it.
fn stdin_file() -> Option<File> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        Some(File::from(io::stdin().as_fd().try_clone_to_owned().ok()?))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        Some(File::from(
            io::stdin().as_handle().try_clone_to_owned().ok()?,
        ))
    }
    #[cfg(not(any(unix, windows)))]
    None
}

/// Print a message, ignoring failure. The exit status reports the outcome.
fn diagnostic(message: impl Display) {
    let _ = writeln!(io::stderr(), "{message}");
}

fn run(command: Command) -> Result<()> {
    let stdin = Path::new("-");
    if command
        .inputs()
        .iter()
        .filter(|path| **path == stdin)
        .count()
        > 1
    {
        return Err(STDIN_CONFLICT.into());
    }
    match &command {
        Command::Keygen { output, .. }
        | Command::PublicKey { output, .. }
        | Command::Encrypt { output, .. }
        | Command::Decrypt { output, .. }
        | Command::Sign { output, .. } => output.check()?,
        Command::Verify { .. } => {}
    }
    let mut inputs = Inputs::default();
    match command {
        Command::Keygen { password, output } => {
            let pw = inputs.password(&password, "New passphrase: ")?;
            if password.passphrase_file.is_none()
                && pw != inputs.password(&password, "Confirm passphrase: ")?
            {
                return Err("passphrases differ".into());
            }
            let key = SecretKey::generate()?.encrypt(&pw)?;
            output.write(|out| Ok(writeln!(out, "{key}")?))
        }
        Command::PublicKey { signer, output } => {
            let pk = inputs.signer(&signer)?.public_key();
            output.write(|out| Ok(writeln!(out, "{}", pk.encode())?))
        }
        Command::Encrypt {
            signer,
            recipient,
            output,
            input,
        } => {
            let recipients = inputs.public_keys(&recipient)?;
            let sk = inputs.signer(&signer)?;
            let body = inputs.open(&input)?;
            output.write(|out| Ok(actual_trash::encrypt(&sk, &recipients, body, out)?))
        }
        Command::Decrypt {
            identity,
            sender,
            password,
            output,
            input,
        } => {
            let senders = inputs.public_keys(&sender)?;
            let identities = inputs.identities(&identity, &password)?;
            let matched = output.write(|out| {
                let file = if input == stdin {
                    stdin_file()
                } else {
                    Some(open_file(&input)?)
                };
                if let Some(mut file) = file {
                    if file.metadata().is_ok_and(|m| m.is_file()) && file.stream_position().is_ok()
                    {
                        return Ok(actual_trash::decrypt_seekable(
                            &identities,
                            &senders,
                            WithPath(&input, file),
                            out,
                        )?);
                    }
                    return Ok(actual_trash::decrypt(
                        &identities,
                        &senders,
                        WithPath(&input, file),
                        out,
                    )?);
                }
                Ok(actual_trash::decrypt(
                    &identities,
                    &senders,
                    inputs.open(&input)?,
                    out,
                )?)
            })?;
            let from = senders.iter().position(|pk| *pk == matched.sender).unwrap();
            let to = identities
                .iter()
                .position(|key| key.public_key() == matched.recipient)
                .unwrap();
            diagnostic(format_args!(
                "Authenticated {:?} for {:?}",
                sender[from], identity[to]
            ));
            Ok(())
        }
        Command::Sign {
            signer,
            output,
            input,
        } => {
            let sig = inputs.signer(&signer)?.sign(inputs.open(&input)?)?;
            output.write(|out| Ok(out.write_all(&sig)?))
        }
        Command::Verify {
            signer,
            signature,
            input,
        } => {
            let signers = inputs.public_keys(&signer)?;
            let sig = inputs.bytes(&signature, SIGNATURE_SIZE)?;
            let pk = actual_trash::verify(&signers, inputs.open(&input)?, &sig)?;
            let index = signers
                .iter()
                .position(|candidate| candidate == pk)
                .unwrap();
            diagnostic(format_args!("Verified signature from {:?}", signer[index]));
            Ok(())
        }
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
fn output_created_after_check_is_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let output = Output {
        output: dir.path().join("out"),
    };
    output.check().unwrap();
    let result = output.write(|out| {
        out.write_all(b"new")?;
        std::fs::write(&output.output, b"keep")?;
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(std::fs::read(&output.output).unwrap(), b"keep");
}
