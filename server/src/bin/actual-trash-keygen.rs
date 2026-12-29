#![forbid(unsafe_code)]

use actual_trash_keys::Identity;
use actual_trash_server::{https::Result, provision};
use clap::Parser;
use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

/// Provision ML-DSA-87 signers. Every command prints the public fingerprint.
#[derive(Parser)]
enum Command {
    /// Create a new plaintext signing seed in a private directory.
    Generate { seed: PathBuf },
    /// Derive a raw verification key from a signing seed.
    Public { seed: PathBuf, output: PathBuf },
    /// Print the fingerprint of a raw verification key.
    Fingerprint { key: PathBuf },
}

fn save(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(())
}

fn main() -> Result<()> {
    let id = match Command::parse() {
        Command::Generate { seed } => {
            let mut bytes = Zeroizing::new([0; 32]);
            getrandom::fill(bytes.as_mut()).map_err(|_| "could not generate fresh signing seed")?;
            let signer = provision::signing_key(bytes.as_slice(), None)?;
            save(&seed, bytes.as_slice())?;
            Identity::from(signer.verifying_key())
        }
        Command::Public { seed, output } => {
            let signer = provision::signing_key(File::open(seed)?, None)?;
            save(&output, signer.verifying_key().as_bytes())?;
            Identity::from(signer.verifying_key())
        }
        Command::Fingerprint { key } => Identity::from(provision::verifying_key(File::open(key)?)?),
    };
    writeln!(io::stdout().lock(), "{id}")?;
    Ok(())
}
