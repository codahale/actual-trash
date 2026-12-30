#![forbid(unsafe_code)]
mod common;

use actual_trash_keys::{
    checkpoint::{WitnessPolicy, WitnessedCheckpoint},
    log::admission::Limits,
};
use actual_trash_server::{
    LogService, audit_log,
    https::{SubmissionToken, connector},
    provision::{self, Result},
    publication::Publisher,
};
use clap::{Parser, Subcommand};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    num::NonZeroU32,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

/// Operate an Actual Trash transparency log.
#[derive(Parser)]
struct Args {
    /// Path to the append-only log journal.
    #[arg(long, value_name = "JOURNAL")]
    db: PathBuf,
    /// Raw 32-byte ML-DSA-87 seed. Required for init and serve only.
    #[arg(long)]
    signing_seed: Option<PathBuf>,
    /// Pinned raw log verification key. Required for audit.
    #[arg(long)]
    signing_vk: Option<PathBuf>,
    /// Repeat for each pinned witness. Supply just the key file for audit.
    #[arg(long, value_name = "KEY_FILE[=BASE_URL]")]
    witness: Vec<String>,
    /// Required cosignatures. Set to zero to explicitly disable witnessing.
    #[arg(long)]
    threshold: usize,
    /// Maximum witnesses with compromised keys, lost state or unreliable clocks.
    #[arg(long, default_value_t = 0)]
    faults: usize,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create an empty journal, refusing to overwrite an existing file.
    Init,
    /// Replay a read-only snapshot with public pins and no network access.
    Audit {
        /// Independently retained binary /checkpoint response.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },
    /// Serve an existing journal and resume outstanding publication.
    Serve {
        #[command(flatten)]
        listen: common::Listen,
        /// PEM trust anchors for direct witness connections.
        #[arg(long)]
        ca: Option<PathBuf>,
        /// File containing the bearer token for ordinary submissions.
        #[arg(long)]
        submission_token: Option<PathBuf>,
        /// Seconds between growth checks. Idle checkpoints renew every minute.
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=60))]
        interval_seconds: u64,
        /// Fixed admission window in seconds, aligned to Unix time.
        #[arg(long, default_value_t = Limits::default().window_seconds)]
        window_seconds: NonZeroU32,
        /// Cap successful publications and unregistered revocations per window.
        #[arg(long)]
        max_publications: Option<NonZeroU32>,
        /// Cap ordinary admissions for one identity per window.
        #[arg(long)]
        max_per_identity: Option<NonZeroU32>,
        /// Cap attempts per socket peer per window, separately for active revocations.
        #[arg(long)]
        max_per_ip: Option<NonZeroU32>,
    },
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let args = Args::parse();
    let service = || -> Result<LogService> {
        let seed = args
            .signing_seed
            .as_deref()
            .ok_or("init and serve require --signing-seed")?;
        let peers = args
            .witness
            .iter()
            .map(|binding| {
                let (key, url) = common::binding(binding)?;
                Ok((key, url.parse()?))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(LogService::new(
            args.db.clone(),
            common::signer(seed, args.signing_vk.as_deref())?,
            peers,
            args.threshold,
            args.faults,
        )?)
    };
    match args.command {
        Command::Init => Ok(service()?.initialize()?),
        Command::Audit { checkpoint } => {
            if args.signing_seed.is_some() {
                return Err("audit does not accept --signing-seed".into());
            }
            let pin = args.signing_vk.ok_or("audit requires --signing-vk")?;
            let log = provision::verifying_key(File::open(pin)?)?;
            let witnesses = args
                .witness
                .iter()
                .map(|path| provision::verifying_key(File::open(path)?))
                .collect::<Result<Vec<_>>>()?;
            let policy = WitnessPolicy::new(&witnesses, args.threshold, args.faults)?;
            let retained = checkpoint
                .map(|path| {
                    let mut bytes = Vec::new();
                    File::open(path)?
                        .take(WitnessedCheckpoint::MAX_SIZE as u64 + 1)
                        .read_to_end(&mut bytes)?;
                    Ok::<_, io::Error>(bytes)
                })
                .transpose()?;
            let report =
                audit_log(args.db, &log, policy, retained.as_deref()).map_err(|e| e.to_string())?;
            let size = |n: Option<u64>| n.map_or_else(|| "none".into(), |n| n.to_string());
            let mut out = io::stdout().lock();
            write!(out, "size={} root=", report.size)?;
            for byte in report.root {
                write!(out, "{byte:02x}")?;
            }
            writeln!(
                out,
                " active={} revoked={} published={} pending={} retained={}",
                report.active,
                report.revoked,
                size(report.published),
                size(report.pending),
                size(report.retained)
            )?;
            Ok(())
        }
        Command::Serve {
            listen,
            ca,
            submission_token,
            interval_seconds,
            window_seconds,
            max_publications,
            max_per_identity,
            max_per_ip,
        } => {
            let limits = Limits {
                window_seconds,
                publications: max_publications,
                per_identity: max_per_identity,
            };
            let mut log = service()?.with_admission(limits, max_per_ip);
            if let Some(path) = submission_token {
                log = log.with_submission_token(SubmissionToken::read(File::open(path)?)?);
            }
            let log = Arc::new(log);
            let tls = ca.map(|file| connector(&fs::read(file)?)).transpose()?;
            let publisher = Publisher::new(log.clone(), tls)?;
            listen
                .run(
                    log.router()?,
                    publisher.run(Duration::from_secs(interval_seconds)),
                )
                .await
        }
    }
}
