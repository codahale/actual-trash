#![forbid(unsafe_code)]
mod common;

use actual_trash_keys::Identity;
use actual_trash_server::{
    https::{SubmissionToken, connector},
    provision::{self, Result},
    storage::log::{Config, Limits, Log, Publisher, router},
};
use clap::{Parser, Subcommand};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Write},
    num::NonZeroU32,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

/// Admit events and publish validated Actual Trash checkpoints.
#[derive(Parser)]
struct Args {
    /// Log database.
    #[arg(long)]
    db: PathBuf,
    /// Rollback record outside the database's backup and restore domain.
    #[arg(long)]
    independent: PathBuf,
    /// Raw 32-byte log signing seed for init and serve.
    #[arg(long)]
    signing_seed: Option<PathBuf>,
    /// Pinned raw log verification key. Required for audit.
    #[arg(long)]
    signing_vk: Option<PathBuf>,
    /// Repeat for every pinned witness. Serve requires URLs. Audit takes keys only.
    #[arg(long, required = true, value_name = "KEY_FILE[=BASE_URL]")]
    witness: Vec<String>,
    /// Number of distinct cosignatures required to publish.
    #[arg(long)]
    threshold: usize,
    /// Maximum number of faulty witnesses.
    #[arg(long, default_value_t = 0)]
    faults: usize,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Reserve genesis only after independently establishing first use of the log key.
    Init,
    /// Replay the stopped log offline and check its independent record.
    Audit {
        /// Also check an independently retained binary /checkpoint response.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },
    /// Resume publication and serve the published prefix.
    Serve {
        #[command(flatten)]
        listen: common::Listen,
        /// PEM trust anchors for direct witness connections.
        #[arg(long)]
        ca: Option<PathBuf>,
        /// File containing a bearer token required for publications.
        #[arg(long)]
        submission_token: Option<PathBuf>,
        /// Milliseconds to accumulate a batch after idle. Backlog drains immediately.
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u64).range(1..=60000))]
        batch_delay_ms: u64,
        /// Maximum bytes per new cosign request including catch-up reserve (2–64 MiB).
        #[arg(long, default_value_t = Log::DEFAULT_BATCH_BYTES)]
        max_batch_bytes: usize,
        /// Fixed admission window in seconds, aligned to Unix time.
        #[arg(long, default_value_t = Limits::default().window_seconds)]
        window_seconds: NonZeroU32,
        /// Cap new publications per window.
        #[arg(long)]
        max_publications: Option<NonZeroU32>,
        /// Cap new revocations separately per window.
        #[arg(long)]
        max_revocations: Option<NonZeroU32>,
        /// Cap admissions per identity per window, separately for revocations.
        #[arg(long)]
        max_per_identity: Option<NonZeroU32>,
        /// Cap attempts per socket peer per window, separately for revocations.
        #[arg(long)]
        max_per_ip: Option<NonZeroU32>,
    },
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let args = Args::parse();
    let mut peers = BTreeMap::new();
    let mut witnesses = Vec::new();
    for witness in &args.witness {
        let key = if matches!(args.command, Command::Serve { .. })
            || matches!(args.command, Command::Init) && witness.contains('=')
        {
            let (key, url) = common::binding(witness)?;
            peers.insert(Identity::from(&key), url.parse()?);
            key
        } else {
            provision::verifying_key(File::open(witness)?)?
        };
        witnesses.push(key);
    }
    let config = |log| Config {
        db: args.db,
        independent: args.independent,
        log,
        witnesses,
        threshold: args.threshold,
        faults: args.faults,
    };
    let signer = || {
        let seed = args
            .signing_seed
            .as_deref()
            .ok_or("init and serve require --signing-seed")?;
        common::signer(seed, args.signing_vk.as_deref())
    };
    match args.command {
        Command::Init => config(signer()?.verifying_key().clone()).initialize()?,
        Command::Audit { checkpoint } => {
            if args.signing_seed.is_some() {
                return Err("audit does not accept --signing-seed".into());
            }
            let pin = args.signing_vk.ok_or("audit requires --signing-vk")?;
            let config = config(provision::verifying_key(File::open(pin)?)?);
            let retained = if let Some(path) = checkpoint {
                let max = config.pins()?.max_certificate_len();
                let mut bytes = Vec::new();
                File::open(path)?
                    .take(max as u64 + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() > max {
                    return Err("oversized checkpoint".into());
                }
                Some(bytes)
            } else {
                None
            };
            let report = config.audit(retained.as_deref())?;
            let size = |n: Option<u64>| n.map_or_else(|| "none".into(), |n| n.to_string());
            writeln!(
                io::stdout().lock(),
                "admitted={} published={} pending={}",
                report.admitted,
                size(report.published),
                size(report.pending)
            )?;
        }
        Command::Serve {
            listen,
            ca,
            submission_token,
            batch_delay_ms,
            max_batch_bytes,
            window_seconds,
            max_publications,
            max_revocations,
            max_per_identity,
            max_per_ip,
        } => {
            let limits = Limits {
                window_seconds,
                publications: max_publications,
                revocations: max_revocations,
                per_identity: max_per_identity,
                per_ip: max_per_ip,
            };
            let token = submission_token
                .map(|path| SubmissionToken::read(File::open(path)?))
                .transpose()?;
            let tls = ca.map(|path| connector(&fs::read(path)?)).transpose()?;
            let key = signer()?;
            let log = Arc::new(Log::open_with_batch_limit(
                config(key.verifying_key().clone()),
                max_batch_bytes,
            )?);
            let publisher = Publisher::new(log.clone(), key, peers, tls)?;
            listen
                .run(
                    router(log, token, limits),
                    publisher.run(Duration::from_millis(batch_delay_ms)),
                )
                .await?;
        }
    }
    Ok(())
}
