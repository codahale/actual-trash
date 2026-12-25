//! CLI argument definitions, validation, and help text.
use std::path::PathBuf;

use actual_trash::{MAX_MESSAGE_LEN, MAX_RECIPIENTS, PaddingPolicy, keyring::Argon2Params};
use clap::{Args, Parser, Subcommand};

use crate::Result;

#[derive(Parser)]
#[command(
    name = "actual-trash",
    version,
    about = "Encrypt and sign files with Actual Trash (experimental)",
    after_help = "Use - for stdin or stdout. Only one input can use stdin.\nExisting output files are never overwritten.\nIdentities are referenced by unique nickname or 128-character hex public key.\nFor encrypt, decrypt (without --check), and sign, -o is required; use -o - for stdout.\nFor verify, -o requires a filename; export defaults to stdout.\nRun actual-trash <COMMAND> --help for examples."
)]
pub(crate) struct Cli {
    /// Directory holding the local public and secret keyrings (or set ACTUAL_TRASH_DATA_DIR).
    #[arg(long, global = true, value_name = "DIR")]
    pub(crate) data_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Generate a new identity and store it in the local keyrings.
    ///
    /// Prints the new 128-character hex public identity to stdout. The first
    /// generated identity automatically becomes the default secret identity.
    #[command(after_help = "Example\n  actual-trash keygen alice")]
    Keygen {
        /// Optional unique raw UTF-8 nickname(s) for the new identity.
        #[arg(value_name = "NICKNAME")]
        nicknames: Vec<String>,
        /// Set the newly generated identity as the default secret identity.
        #[arg(long)]
        default: bool,
        /// Total Argon2id memory in KiB (32768 to 524288; default 64 MiB).
        /// Only valid when creating a new secret keyring.
        #[arg(long)]
        memory_kib: Option<u32>,
        /// Argon2id passes over memory (2 to 8; default 3).
        /// Only valid when creating a new secret keyring.
        #[arg(long)]
        iterations: Option<u32>,
        /// Argon2id lanes (1 to 16; default 4). Lanes are processed serially.
        /// Only valid when creating a new secret keyring.
        #[arg(long)]
        lanes: Option<u32>,
        #[command(flatten)]
        password: Password,
    },
    /// Export a signed public key set for an identity you control.
    #[command(after_help = "Example\n  actual-trash export -i alice -o alice.pub")]
    Export {
        /// Identity to export (nickname or hex public key; defaults to default secret identity).
        #[arg(short, long, value_name = "ID")]
        identity: Option<String>,
        #[command(flatten)]
        password: Password,
        #[command(flatten)]
        output: Output,
    },
    /// Import a signed public key set into the local public keyring.
    ///
    /// If the identity already exists, any additional ML-KEM keys are added
    /// and existing keys have their validity windows updated. Unlocking the
    /// secret keyring is only required when assigning --nickname.
    #[command(after_help = "Example\n  actual-trash import --nickname bob bob.pub")]
    Import {
        /// Assign unique raw UTF-8 nickname(s) to the imported identity.
        #[arg(short, long = "nickname", value_name = "NAME")]
        nicknames: Vec<String>,
        #[command(flatten)]
        password: Password,
        /// Signed public key set file (.pub) or - for stdin.
        #[arg(default_value = "-")]
        input: PathBuf,
    },
    /// Manage unique raw UTF-8 nicknames stored in the encrypted secret keyring.
    #[command(
        subcommand,
        after_help = "Example\n  actual-trash nickname add <ID> work"
    )]
    Nickname(NicknameCommand),
    /// Show or set the default secret identity used when -i is omitted.
    #[command(after_help = "Example\n  actual-trash default alice")]
    Default {
        /// Secret identity to set as default (nickname or hex public key). Omit to show current default.
        #[arg(value_name = "ID")]
        identity: Option<String>,
        #[command(flatten)]
        password: Password,
    },
    /// Sign and encrypt a file for one or more recipients in the keyring.
    #[command(after_help = "Example\n  actual-trash encrypt --to-self -r bob -o note.at note.txt")]
    Encrypt {
        /// Signing identity (nickname or hex public key; defaults to default secret identity).
        #[arg(short, long, value_name = "ID")]
        identity: Option<String>,
        /// Recipient identity (nickname or hex public key). Repeat for each recipient.
        #[arg(short, long, required_unless_present = "to_self", value_name = "ID")]
        recipient: Vec<String>,
        /// Include your signing identity so you can decrypt the file later. Can be used without -r.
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
        #[command(flatten)]
        password: Password,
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
    #[command(after_help = "Example\n  actual-trash decrypt -o note.txt note.at")]
    Decrypt(DecryptArgs),
    /// Sign a file without encrypting it.
    #[command(after_help = "Example\n  actual-trash sign -o note.sig note.txt")]
    Sign {
        /// Signing identity (nickname or hex public key; defaults to default secret identity).
        #[arg(short, long, value_name = "ID")]
        identity: Option<String>,
        /// Include the file length and tree hashes for incremental and range verification.
        #[arg(long)]
        indexed: bool,
        #[command(flatten)]
        password: Password,
        /// Write to a new file or use -o - to stream to stdout. Required.
        ///
        /// Existing files are never replaced; file outputs are created only on
        /// success.
        #[arg(short, long, value_name = "FILE")]
        output: PathBuf,
        /// File to sign or - for stdin.
        #[arg(default_value = "-")]
        input: PathBuf,
    },
    /// Check a detached signature on a file.
    #[command(after_help = "Example\n  actual-trash verify -S note.sig note.txt")]
    Verify(VerifyArgs),
}

#[derive(Subcommand)]
pub(crate) enum NicknameCommand {
    /// Assign a unique nickname to an identity in the keyring.
    #[command(after_help = "Example\n  actual-trash nickname add alice work")]
    Add {
        /// Target identity (existing nickname or 128-character hex public key).
        #[arg(value_name = "ID")]
        identity: String,
        /// New unique raw UTF-8 nickname.
        #[arg(value_name = "NICKNAME")]
        nickname: String,
        #[command(flatten)]
        password: Password,
    },
    /// Remove a nickname from the secret keyring.
    #[command(after_help = "Example\n  actual-trash nickname remove work")]
    Remove {
        /// Nickname to remove.
        #[arg(value_name = "NICKNAME")]
        nickname: String,
        #[command(flatten)]
        password: Password,
    },
    /// List nicknames (all, or for a specific identity).
    #[command(after_help = "Example\n  actual-trash nickname list")]
    List {
        /// Optional identity filter (nickname or 128-character hex public key).
        #[arg(value_name = "ID")]
        identity: Option<String>,
        #[command(flatten)]
        password: Password,
    },
}

#[derive(Args)]
#[command(group(clap::ArgGroup::new("action").required(true).args(["check", "output"])))]
pub(crate) struct DecryptArgs {
    /// Secret identity to try (nickname or hex public key). Repeat for more.
    /// When omitted, tries all secret identities starting with the default.
    #[arg(short, long, value_name = "ID")]
    pub(crate) identity: Vec<String>,
    /// Acceptable sender identity (nickname or hex public key). Repeat for more.
    /// When omitted, accepts any identity in the public keyring.
    #[arg(short, long, value_name = "ID")]
    pub(crate) sender: Vec<String>,
    /// Suppress success messages on stderr (matched sender/recipient, and file size with --check).
    #[arg(short, long)]
    pub(crate) quiet: bool,
    /// Verify the whole message without extracting the file.
    ///
    /// Report the matched identities and the original file size on stderr.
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
    /// Acceptable signer identity (nickname or hex public key). Repeat for more.
    /// When omitted, accepts any identity in the public keyring without unlocking the secret keyring.
    #[arg(short, long, value_name = "ID")]
    pub(crate) signer: Vec<String>,
    /// Flat or indexed signature file.
    #[arg(short = 'S', long, value_name = "FILE")]
    pub(crate) signature: PathBuf,
    /// Start verifying at this byte offset in the file (default 0).
    #[arg(long, value_name = "BYTES")]
    pub(crate) offset: Option<u64>,
    /// Verify this many bytes (default through the end of the file).
    #[arg(long, value_name = "BYTES")]
    pub(crate) length: Option<u64>,
    /// Suppress success messages on stderr (matched signer identity).
    #[arg(short, long)]
    pub(crate) quiet: bool,
    #[command(flatten)]
    pub(crate) password: Password,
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
    /// Read the secret keyring passphrase from a file (or - for stdin) instead of prompting.
    ///
    /// The input must be 1 byte to 4 KiB of raw UTF-8, excluding one optional
    /// trailing LF or CRLF. Embedded newlines and a lone trailing CR are
    /// preserved; leading UTF-8 BOMs are rejected, and no Unicode
    /// normalization is performed.
    #[arg(long, value_name = "FILE")]
    pub(crate) passphrase_file: Option<PathBuf>,
}

pub(crate) fn parse_custom_argon2(
    memory_kib: Option<u32>,
    iterations: Option<u32>,
    lanes: Option<u32>,
) -> Result<Option<Argon2Params>> {
    if memory_kib.is_none() && iterations.is_none() && lanes.is_none() {
        return Ok(None);
    }
    let defaults = Argon2Params::default();
    let params = Argon2Params::new(
        memory_kib.unwrap_or_else(|| defaults.memory_kib()),
        iterations.unwrap_or_else(|| defaults.iterations()),
        lanes.unwrap_or_else(|| defaults.lanes()),
    )?;
    Ok(Some(params))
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
