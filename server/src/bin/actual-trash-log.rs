#![forbid(unsafe_code)]
mod common;

use actual_trash_server::{
    LogService,
    https::{Result, connector},
    publication::Publisher,
};
use clap::{Parser, Subcommand};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

/// Operate an Actual Trash transparency log.
#[derive(Parser)]
struct Args {
    #[arg(long)]
    db: PathBuf,
    /// Path to the raw 32-byte ML-DSA-87 signing seed.
    #[arg(long)]
    signing_seed: PathBuf,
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
    let log = Arc::new(LogService::new(
        args.db,
        common::signing_key(&args.signing_seed)?,
        peers,
        args.threshold,
        args.faults,
    )?);
    match args.command {
        Command::Init => Ok(log.initialize()?),
        Command::Serve {
            listen,
            ca,
            interval_seconds,
        } => {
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
