use actual_trash_client::thin::valid_piv_slot;
use actual_trash_keys::Identity;
use clap::{Args, Parser, Subcommand};
use std::{num::NonZeroU32, path::PathBuf, str::FromStr};

/// Manage Actual Trash identities and exchange authenticated files.
#[derive(Parser, Debug)]
#[command(name = "actual-trash", version)]
pub(crate) struct Cli {
    /// Local TOML profile. Paths inside it are relative to the profile.
    #[arg(long, global = true, default_value = "actual-trash.toml")]
    pub config: PathBuf,
    /// Reject unchecked senders and hardware signing. Hide message rejection details.
    #[arg(long, global = true)]
    pub automated: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub(crate) enum Command {
    /// Initialize a new private store. Seeds are stored in plaintext.
    Init,
    /// Show the pinned checkpoint and per-identity coverage and freshness.
    Status,
    /// Save the latest pinned certificate to trusted storage.
    ExportPin {
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Restore the most recent pinned certificate from a trusted backup.
    RestorePin { input: PathBuf },
    /// Allow a new pin after loss of the latest checkpoint.
    ResetPin {
        /// Accept that continuity with the lost checkpoint cannot be verified.
        #[arg(long)]
        accept_loss: bool,
    },
    /// Refresh all contacts and owners, or a selected subset.
    Sync {
        /// Zero-based index into the configured directory URLs.
        #[arg(long, default_value_t = 0)]
        directory: usize,
        /// Refresh contacts without requesting any owner histories.
        #[arg(long, conflicts_with_all = ["owner","contact"])]
        contacts: bool,
        /// Refresh the bucket containing this tracked contact.
        #[arg(long, conflicts_with = "owner")]
        contact: Option<Identity>,
        /// Audit this local identity and refresh the contacts in its bucket.
        #[arg(long)]
        owner: Option<Identity>,
    },
    /// Manage local signing identities.
    #[command(subcommand)]
    Identity(Identities),
    /// Manage locally pinned nicknames.
    #[command(subcommand)]
    Contact(Contacts),
    /// Register a new identity with the log and optionally enable encryption.
    Publish {
        id: Identity,
        #[arg(long)]
        signing_only: bool,
    },
    /// Publish a fresh encryption key for a registered identity.
    Rotate { id: Identity },
    /// Publish a transition to signing only.
    Retire { id: Identity },
    /// Resubmit one exact publication by its full event hash.
    Retry {
        id: Identity,
        #[arg(value_parser = key_hash)]
        hash: [u8; 64],
    },
    /// Show the audited milestones for one exact publication.
    Publication {
        id: Identity,
        #[arg(value_parser = key_hash)]
        hash: [u8; 64],
    },
    /// List, export, import locally or submit a permanent revocation.
    #[command(subcommand)]
    Revoke(Revocations),
    /// Show outstanding local publication alerts and key mismatches.
    Alerts,
    /// Show or set a retired key limit. Lowering it prunes immediately.
    Retention { id: Identity, keep: Option<u8> },
    /// List locally held decryption keys by role and full public key hash.
    ReceiverKeys { id: Identity },
    /// Immediately remove one local decryption key, including a pending retry.
    DiscardKey {
        id: Identity,
        #[arg(value_parser = key_hash)]
        hash: [u8; 64],
    },
    /// Remove all retired decryption keys for an identity.
    Prune { id: Identity },
    /// Encrypt for pinned contacts using the cached state.
    Encrypt {
        #[arg(long)]
        from: Identity,
        /// Recipient nickname. Repeat for multiple contacts.
        #[arg(long, required_unless_present = "include_self")]
        to: Vec<String>,
        /// Also encrypt for the signing identity.
        #[arg(long = "self")]
        include_self: bool,
        #[command(flatten)]
        io: Files,
    },
    /// Decrypt a message offline, optionally reading only an authenticated range.
    Decrypt {
        #[command(flatten)]
        senders: Senders,
        #[arg(long, value_name = "OFFSET[:LENGTH]")]
        range: Option<Range>,
        #[command(flatten)]
        io: Files,
    },
    /// Authenticate a message offline and print its payload length.
    Authenticate {
        #[command(flatten)]
        senders: Senders,
        #[arg(default_value = "-")]
        input: PathBuf,
    },
    /// Create a flat or indexed detached signature.
    Sign {
        #[arg(long)]
        from: Identity,
        #[arg(long)]
        indexed: bool,
        #[command(flatten)]
        io: Files,
    },
    /// Verify a detached signature. By default print the verified length.
    Verify {
        #[arg(long, short)]
        signature: PathBuf,
        /// Require this exact signer instead of checking all pinned identities.
        #[arg(long)]
        signer: Option<Identity>,
        /// Extract an indexed range from seekable files.
        #[arg(long, value_name = "OFFSET[:LENGTH]")]
        range: Option<Range>,
        /// Copy verified bytes here. A range defaults to stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(default_value = "-")]
        input: PathBuf,
    },
}

#[derive(Debug, Args)]
pub(crate) struct Senders {
    /// Limit sender checks to these identities. Repeat to select several.
    #[arg(long, conflicts_with = "no_senders")]
    pub sender: Vec<Identity>,
    /// Select an empty set of sender identities.
    #[arg(long)]
    pub no_senders: bool,
}

#[derive(Debug, Args)]
pub(crate) struct Files {
    /// Input file or - for stdin.
    #[arg(default_value = "-")]
    pub input: PathBuf,
    /// New output file or - for stdout.
    #[arg(short, long, default_value = "-")]
    pub output: PathBuf,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Identities {
    /// Generate a signing identity and print its ID. Defaults to software.
    Generate {
        #[command(subcommand)]
        hardware: Option<Provider>,
    },
    /// Bind an existing signing key generated on a YubiKey.
    Attach {
        #[command(subcommand)]
        key: Attachment,
    },
    /// Read a raw 32-byte signing seed from a private file or stdin.
    Import {
        #[arg(default_value = "-")]
        input: PathBuf,
    },
    /// List identities, signing providers, publication state and retention limits.
    List,
    /// Back up authorized Publish hashes without exporting any secret keys.
    ExportAuthorizations {
        id: Identity,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Merge a trusted backup of the original publication authorizations.
    ImportAuthorizations { id: Identity, input: PathBuf },
    /// Start owner recovery. Follow with sync --owner ID to replay the history.
    Recover { id: Identity },
}

#[derive(Debug, Subcommand)]
pub(crate) enum Provider {
    /// Require user presence on this Mac (experimental secure-enclave feature).
    SecureEnclave,
    /// Generate in an empty USB PIV slot (experimental yubikey feature).
    #[command(name = "yubikey")]
    YubiKey(Token),
}

#[derive(Debug, Subcommand)]
pub(crate) enum Attachment {
    #[command(name = "yubikey")]
    YubiKey(Token),
}

#[derive(Debug, Args)]
pub(crate) struct Token {
    /// Exact decimal USB token serial number.
    #[arg(long)]
    pub serial: NonZeroU32,
    /// Two hexadecimal digits identifying a PIV key slot.
    #[arg(long, default_value = "9c", value_parser = slot)]
    pub slot: u8,
}

fn key_hash(s: &str) -> Result<[u8; 64], &'static str> {
    // The same canonical lowercase hex encoding as a participant ID.
    s.parse::<Identity>()
        .map(|value| *value.as_bytes())
        .map_err(|_| "expected 128 lowercase hexadecimal characters")
}

pub(crate) fn slot(value: &str) -> Result<u8, &'static str> {
    if value.len() == 2
        && value.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(slot) = u8::from_str_radix(value, 16)
        && valid_piv_slot(slot)
    {
        return Ok(slot);
    }
    Err("expected a PIV slot (82-95, 9a, 9c, 9d or 9e)")
}

#[derive(Debug, Subcommand)]
pub(crate) enum Contacts {
    /// Pin an identity obtained out of band.
    Add { name: String, id: Identity },
    /// Remove an exact binding.
    Remove { name: String, id: Identity },
    /// List local bindings and recipient readiness.
    List,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Revocations {
    /// List retained revocation certificates by full event hash.
    List { id: Identity },
    /// Export a retained revocation or create an inactive backup certificate.
    Export {
        id: Identity,
        /// Select a retained certificate by its full event hash.
        #[arg(long, value_parser = key_hash)]
        hash: Option<[u8; 64]>,
        #[arg(short, long, default_value = "-")]
        output: PathBuf,
    },
    /// Apply a canonical certificate to this client only.
    Import {
        #[arg(default_value = "-")]
        input: PathBuf,
    },
    /// Activate a revocation locally and submit it to the log.
    Submit {
        /// Intended identity, checked against the certificate before activation.
        id: Identity,
        /// Retry a retained certificate by its full event hash.
        #[arg(long, value_parser = key_hash, conflicts_with = "input")]
        hash: Option<[u8; 64]>,
        /// Submit without reading the publication credential.
        #[arg(long)]
        without_token: bool,
        #[arg(default_value = "-")]
        input: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Range {
    pub offset: u64,
    pub length: Option<u64>,
}

impl FromStr for Range {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        fn number(s: &str) -> Result<u64, &'static str> {
            if !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err("expected decimal byte count");
            }
            s.parse().map_err(|_| "expected unsigned 64-bit byte count")
        }
        let (start, length) = match s.split_once(':') {
            Some((start, len)) => (start, Some(number(len)?)),
            None => (s, None),
        };
        Ok(Self {
            offset: number(start)?,
            length,
        })
    }
}
