#![forbid(unsafe_code)]
mod common;

use actual_trash_keys::log::admission::Limits;
use actual_trash_server::{
    LogService,
    https::{Result, connector},
    publication::Publisher,
};
use clap::{Parser, Subcommand};
use std::{fs, num::NonZeroU32, path::PathBuf, sync::Arc, time::Duration};

/// Operate an Actual Trash transparency log.
#[derive(Parser)]
struct Args {
    #[arg(long)]
    db: PathBuf,
    #[command(flatten)]
    signer: common::Signer,
    /// Repeat for each pinned witness.
    #[arg(long, value_name = "KEY_FILE=HTTPS_BASE_URL")]
    witness: Vec<String>,
    /// Required cosignatures. Set to zero to explicitly disable witnessing.
    #[arg(long)]
    threshold: usize,
    #[arg(long, default_value_t = 0)]
    faults: usize,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create an empty database, refusing to overwrite an existing file.
    Init,
    /// Serve an existing database and resume outstanding publication.
    Serve {
        #[command(flatten)]
        listen: common::Listen,
        /// PEM trust anchors for direct witness connections.
        #[arg(long)]
        ca: Option<PathBuf>,
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=86400))]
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
    let peers = args
        .witness
        .iter()
        .map(|binding| {
            let (key, url) = common::binding(binding)?;
            Ok((key, url.parse()?))
        })
        .collect::<Result<Vec<_>>>()?;
    let log = LogService::new(
        args.db,
        args.signer.load()?,
        peers,
        args.threshold,
        args.faults,
    )?;
    match args.command {
        Command::Init => Ok(log.initialize()?),
        Command::Serve {
            listen,
            ca,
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
            let log = Arc::new(log.with_admission(limits, max_per_ip));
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
