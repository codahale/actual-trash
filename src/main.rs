//! Command-line interface to Actual Trash v1.
#![forbid(unsafe_code)]

use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use actual_trash::{PreparedPassphrase, PublicKey, SIGNATURE_SIZE, SecretKey};
use clap::{Args, Parser, Subcommand};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(
    version,
    about = "Encrypt and sign files with Actual Trash v1 (experimental)",
    after_help = "Use - for stdin or stdout. Supply already prepared passphrases. Unicode OpaqueString enforcement is pending."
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

#[derive(Args)]
struct Output {
    /// Write to a new file. Existing files are never replaced.
    #[arg(short, long, default_value = "-", value_name = "FILE")]
    output: PathBuf,
}

impl Output {
    fn write<T>(&self, f: impl FnOnce(&mut dyn Write) -> Result<T>) -> Result<T> {
        if self.output == Path::new("-") {
            let mut out = io::stdout().lock();
            let result = f(&mut out)?;
            out.flush()?;
            Ok(result)
        } else {
            let mut tmp = NamedTempFile::new_in(self.output.parent().unwrap_or(Path::new(".")))?;
            let result = f(tmp.as_file_mut())?;
            tmp.as_file_mut().flush()?;
            tmp.persist_noclobber(&self.output)?;
            Ok(result)
        }
    }
}

#[derive(Args)]
struct Password {
    /// Read the first line for all keys, or prompt per key if omitted.
    /// Passphrases must already be prepared. No Unicode normalization is applied.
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

#[derive(Default)]
struct Inputs {
    used_stdin: bool,
}

impl Inputs {
    fn open(&mut self, path: &Path) -> Result<Box<dyn Read>> {
        if path != Path::new("-") {
            return Ok(Box::new(File::open(path)?));
        }
        if self.used_stdin {
            return Err("only one input can use stdin".into());
        }
        self.used_stdin = true;
        Ok(Box::new(io::stdin().lock()))
    }

    fn bytes(&mut self, path: &Path, limit: u64) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        self.open(path)?.take(limit + 1).read_to_end(&mut buf)?;
        Ok(buf)
    }

    fn public_keys(&mut self, paths: &[PathBuf]) -> Result<Vec<PublicKey>> {
        paths
            .iter()
            .map(|path| Ok(PublicKey::decode(&self.bytes(path, 5548)?)?))
            .collect()
    }

    fn password(&mut self, source: &Password, prompt: &str) -> Result<Zeroizing<String>> {
        let Some(path) = &source.passphrase_file else {
            return Ok(Zeroizing::new(rpassword::prompt_password(prompt)?));
        };
        let mut text = Zeroizing::new(String::new());
        BufReader::new(self.open(path)?).read_line(&mut text)?;
        if text.ends_with('\n') {
            text.pop();
        }
        if text.ends_with('\r') {
            text.pop();
        }
        Ok(text)
    }

    fn unlock(&mut self, path: &Path, passphrase: &str) -> Result<SecretKey> {
        let prepared = PreparedPassphrase::assume_prepared(passphrase)?;
        Ok(SecretKey::decrypt(&self.bytes(path, 87)?, prepared)?)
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

fn run(command: Command) -> Result<()> {
    let mut inputs = Inputs::default();
    match command {
        Command::Keygen { password, output } => {
            let pw = inputs.password(&password, "New passphrase: ")?;
            if password.passphrase_file.is_none()
                && pw != inputs.password(&password, "Confirm passphrase: ")?
            {
                return Err("passphrases differ".into());
            }
            let key = SecretKey::generate()?.encrypt(PreparedPassphrase::assume_prepared(&pw)?)?;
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
                if input != Path::new("-") {
                    let file = File::open(input)?;
                    if file.metadata()?.is_file() {
                        return Ok(actual_trash::decrypt_seekable(
                            &identities,
                            &senders,
                            file,
                            out,
                        )?);
                    }
                    return Ok(actual_trash::decrypt(&identities, &senders, file, out)?);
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
            eprintln!("Authenticated {:?} for {:?}", sender[from], identity[to]);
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
            let sig = inputs.bytes(&signature, SIGNATURE_SIZE as u64)?;
            let pk = actual_trash::verify(&signers, inputs.open(&input)?, &sig)?;
            let index = signers
                .iter()
                .position(|candidate| candidate == pk)
                .unwrap();
            eprintln!("Verified signature from {:?}", signer[index]);
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("actual-trash: {err}");
            ExitCode::FAILURE
        }
    }
}
