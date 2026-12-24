//! CLI argument definitions, validation, and help text.
use std::path::PathBuf;

use actual_trash::{Argon2Params, MAX_MESSAGE_LEN, MAX_RECIPIENTS, PaddingPolicy};
use clap::{Args, Parser, Subcommand};

use crate::Result;

#[derive(Parser)]
#[command(
    name = "actual-trash",
    version,
    about = "Encrypt and sign files with Actual Trash (experimental)",
    after_help = "Use - for stdin or stdout. Only one input can use stdin.\nExisting output files are never overwritten.\nFor encrypt and decrypt (without --check), -o is required; use -o - for stdout.\nFor verify, -o requires a filename; keygen, public-key, and sign default to stdout.\nRun actual-trash <COMMAND> --help for examples."
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Create a secret key protected by a passphrase.
    ///
    /// On Unix, writing to a file (-o FILE) creates an owner-only (0600) file.
    #[command(after_help = "Example\n  actual-trash keygen -o alice.key")]
    Keygen {
        /// Total Argon2id memory in KiB (32768 to 524288; default 64 MiB).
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
    /// Export the signed public key set you can share with others.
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
        ///
        /// 'padme' rounds the encrypted message size up with Padmé (under 12%
        /// overhead). A non-negative integer appends that many additional
        /// padding bytes, not a target total size.
        #[arg(long, default_value = "padme", value_parser = parse_padding, value_name = "MODE")]
        pad: PaddingPolicy,
        /// Dummy recipients to append: 'padme', 'none', or a number of dummy recipients.
        ///
        /// 'padme' rounds the recipient count up with Padmé (counts 1 to 7 are
        /// unchanged and add no dummy recipients). A non-negative integer
        /// appends that many additional dummy recipients, not a target total.
        #[arg(long, default_value = "padme", value_parser = parse_padding, value_name = "MODE")]
        pad_recipients: PaddingPolicy,
        /// Write to a new file or use -o - to stream to stdout. Required.
        ///
        /// Existing files are never replaced; file outputs are created only on
        /// success.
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

#[derive(Args)]
#[command(group(clap::ArgGroup::new("action").required(true).args(["check", "output"])))]
pub(crate) struct DecryptArgs {
    /// Your secret key file. Repeat to try more keys.
    #[arg(short, long, required = true, value_name = "FILE")]
    pub(crate) identity: Vec<PathBuf>,
    /// Public key of a sender you trust. Repeat to accept more senders.
    #[arg(short, long, required = true, value_name = "FILE")]
    pub(crate) sender: Vec<PathBuf>,
    /// Suppress success messages on stderr (matching key paths, and file size with --check).
    #[arg(short, long)]
    pub(crate) quiet: bool,
    /// Verify the whole message without extracting the file.
    ///
    /// Report the matching key paths and the original file size on stderr.
    #[arg(long, conflicts_with_all = ["offset", "length"])]
    pub(crate) check: bool,
    /// Start decrypting at this byte offset in the original file (default 0).
    #[arg(long, value_name = "BYTES")]
    pub(crate) offset: Option<u64>,
    /// Decrypt this many bytes (default through the end of the original file).
    #[arg(long, value_name = "BYTES")]
    pub(crate) length: Option<u64>,
    /// Maximum padded recipient count to scan and accept (1 to 65535; default 65535).
    #[arg(
        long,
        default_value_t = MAX_RECIPIENTS,
        value_parser = parse_max_recipients,
        value_name = "COUNT"
    )]
    pub(crate) max_recipients: usize,
    #[command(flatten)]
    pub(crate) password: Password,
    /// Write to a new file or use -o - to stream to stdout. Required unless using --check.
    ///
    /// Existing files are never replaced. Writing to a file stages the output
    /// and creates the file only after full verification succeeds. Streaming to
    /// stdout (-o -) writes each verified 16 MiB chunk as it arrives; a later
    /// check can still fail.
    #[arg(short, long, value_name = "FILE")]
    pub(crate) output: Option<PathBuf>,
    /// Encrypted file or - for stdin.
    ///
    /// Using --offset or --length requires seekable input. Only the chunks
    /// containing the requested bytes are verified.
    #[arg(default_value = "-")]
    pub(crate) input: PathBuf,
}

#[derive(Args)]
pub(crate) struct VerifyArgs {
    /// Public key of a signer you trust. Repeat to accept more signers.
    #[arg(short, long, required = true, value_name = "FILE")]
    pub(crate) signer: Vec<PathBuf>,
    /// Flat or indexed signature file.
    #[arg(short = 'S', long, value_name = "FILE")]
    pub(crate) signature: PathBuf,
    /// Start verifying at this byte offset in the file (default 0).
    #[arg(long, value_name = "BYTES")]
    pub(crate) offset: Option<u64>,
    /// Verify this many bytes (default through the end of the file).
    #[arg(long, value_name = "BYTES")]
    pub(crate) length: Option<u64>,
    /// Suppress success messages on stderr (matching signer key path).
    #[arg(short, long)]
    pub(crate) quiet: bool,
    /// Save a verified copy to a new file. Omit to check without saving. Cannot write to stdout.
    ///
    /// Existing files are never replaced; the copy is created only after
    /// verification succeeds.
    #[arg(short, long, value_name = "FILE")]
    pub(crate) output: Option<PathBuf>,
    /// Signed file or - for stdin.
    ///
    /// Using --offset or --length requires a seekable file, a seekable
    /// signature, and an indexed signature. Only the leaves containing the
    /// requested bytes are verified.
    #[arg(default_value = "-")]
    pub(crate) input: PathBuf,
}

#[derive(Args)]
pub(crate) struct Output {
    /// Write to a new file or - for stdout. Existing files are never replaced.
    #[arg(short, long, default_value = "-", value_name = "FILE")]
    pub(crate) output: PathBuf,
}

#[derive(Args)]
pub(crate) struct Password {
    /// Read the passphrase from a file (or - for stdin) instead of prompting.
    ///
    /// When -i is repeated (in decrypt), the same passphrase is used for every
    /// secret key. The input must be 1 byte to 4 KiB of raw UTF-8, excluding
    /// one optional trailing LF or CRLF. Embedded newlines and a lone trailing
    /// CR are preserved; leading UTF-8 BOMs are rejected, and no Unicode
    /// normalization is performed.
    #[arg(long, value_name = "FILE")]
    pub(crate) passphrase_file: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct Signer {
    /// Your secret key file.
    #[arg(short, long, value_name = "FILE")]
    pub(crate) identity: PathBuf,
    #[command(flatten)]
    pub(crate) password: Password,
}

pub(crate) fn parse_padding(s: &str) -> std::result::Result<PaddingPolicy, String> {
    match s {
        "none" => Ok(PaddingPolicy::None),
        "padme" => Ok(PaddingPolicy::Padme),
        _ if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s
            .parse::<u64>()
            .map(PaddingPolicy::Extra)
            .map_err(|e| e.to_string()),
        _ => Err("expected 'none', 'padme', or a non-negative integer".into()),
    }
}

pub(crate) fn parse_max_recipients(s: &str) -> std::result::Result<usize, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("expected an integer from 1 to {MAX_RECIPIENTS}"));
    }
    match s.parse::<usize>() {
        Ok(n) if (1..=MAX_RECIPIENTS).contains(&n) => Ok(n),
        _ => Err(format!("expected an integer from 1 to {MAX_RECIPIENTS}")),
    }
}

pub(crate) fn check_message_padding(pad: &PaddingPolicy) -> Result<()> {
    if matches!(pad, PaddingPolicy::Extra(extra) if *extra >= MAX_MESSAGE_LEN) {
        return Err(actual_trash::Error::InvalidLength.into());
    }
    Ok(())
}

pub(crate) fn check_recipient_padding(real: usize, pad: &PaddingPolicy) -> Result<()> {
    if real == 0 || real > MAX_RECIPIENTS {
        return Err(actual_trash::Error::InvalidRecipients.into());
    }
    if matches!(pad, PaddingPolicy::Padme) {
        return Ok(());
    }
    let extra = pad.extra(real as u64);
    let total = usize::try_from(extra)
        .ok()
        .and_then(|n| real.checked_add(n))
        .unwrap_or(usize::MAX);
    if total == 0 || total > MAX_RECIPIENTS {
        return Err(actual_trash::Error::InvalidRecipients.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_mode_parsing_and_bounds() {
        assert!(matches!(parse_padding("none"), Ok(PaddingPolicy::None)));
        assert!(matches!(parse_padding("padme"), Ok(PaddingPolicy::Padme)));
        assert!(matches!(parse_padding("0"), Ok(PaddingPolicy::Extra(0))));
        assert!(matches!(
            parse_padding("4096"),
            Ok(PaddingPolicy::Extra(4096))
        ));
        assert!(matches!(
            parse_padding(&u64::MAX.to_string()),
            Ok(PaddingPolicy::Extra(u64::MAX))
        ));

        for bad in [
            "",
            "NONE",
            "Padme",
            "-1",
            "+1",
            "10k",
            "18446744073709551616",
        ] {
            assert!(parse_padding(bad).is_err(), "{bad:?}");
        }

        check_message_padding(&PaddingPolicy::None).unwrap();
        check_message_padding(&PaddingPolicy::Padme).unwrap();
        check_message_padding(&PaddingPolicy::Extra(0)).unwrap();
        check_message_padding(&PaddingPolicy::Extra(MAX_MESSAGE_LEN - 1)).unwrap();
        assert!(check_message_padding(&PaddingPolicy::Extra(MAX_MESSAGE_LEN)).is_err());
        assert!(check_message_padding(&PaddingPolicy::Extra(u64::MAX)).is_err());

        check_recipient_padding(9, &PaddingPolicy::None).unwrap();
        check_recipient_padding(1, &PaddingPolicy::Padme).unwrap();
        check_recipient_padding(9, &PaddingPolicy::Padme).unwrap();
        check_recipient_padding(63_488, &PaddingPolicy::Padme).unwrap();
        check_recipient_padding(63_489, &PaddingPolicy::Padme).unwrap();
        check_recipient_padding(MAX_RECIPIENTS, &PaddingPolicy::Padme).unwrap();
        check_recipient_padding(1, &PaddingPolicy::Extra(0)).unwrap();
        check_recipient_padding(1, &PaddingPolicy::Extra(MAX_RECIPIENTS as u64 - 1)).unwrap();
        assert!(check_recipient_padding(0, &PaddingPolicy::None).is_err());
        assert!(check_recipient_padding(MAX_RECIPIENTS + 1, &PaddingPolicy::None).is_err());
        assert!(check_recipient_padding(MAX_RECIPIENTS + 1, &PaddingPolicy::Padme).is_err());
        assert!(check_recipient_padding(1, &PaddingPolicy::Extra(MAX_RECIPIENTS as u64)).is_err());
        assert!(
            check_recipient_padding(2, &PaddingPolicy::Extra(MAX_RECIPIENTS as u64 - 1)).is_err()
        );
        assert!(check_recipient_padding(1, &PaddingPolicy::Extra(u64::MAX)).is_err());

        assert_eq!(parse_max_recipients("1").unwrap(), 1);
        assert_eq!(parse_max_recipients("1024").unwrap(), 1024);
        assert_eq!(
            parse_max_recipients(&MAX_RECIPIENTS.to_string()).unwrap(),
            MAX_RECIPIENTS
        );
        for bad in ["", "0", "+1", "-1", "65536", "18446744073709551616", "max"] {
            assert!(parse_max_recipients(bad).is_err(), "{bad:?}");
        }
    }
}
