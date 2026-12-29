#![forbid(unsafe_code)]
mod common;

use actual_trash_server::{WitnessService, provision::Result};
use clap::{Parser, Subcommand};
use std::{future::pending, path::PathBuf, sync::Arc};

/// Operate an Actual Trash blind witness.
#[derive(Parser)]
struct Args {
    /// Path to the raw 32-byte ML-DSA-87 signing seed.
    #[arg(long)]
    signing_seed: PathBuf,
    /// Require the seed to match this pinned raw verification key.
    #[arg(long)]
    signing_vk: Option<PathBuf>,
    /// Existing directory for independent signing records. Never roll it back with the databases.
    #[arg(long)]
    checkpoint_dir: PathBuf,
    /// Repeat for each pinned log, with a distinct database for each.
    #[arg(long, required = true, value_name = "KEY_FILE=DB")]
    log: Vec<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Provision a previously unused witness and log pair. Never use for recovery.
    Init,
    /// Resume from the latest durable state. Never serve a potentially rolled back backup.
    Serve(common::Listen),
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let args = Args::parse();
    let logs = args
        .log
        .iter()
        .map(|binding| {
            let (key, path) = common::binding(binding)?;
            Ok((key, PathBuf::from(path)))
        })
        .collect::<Result<Vec<_>>>()?;
    let witness = Arc::new(WitnessService::new(
        common::signer(&args.signing_seed, args.signing_vk.as_deref())?,
        logs,
        args.checkpoint_dir,
    )?);
    match args.command {
        Command::Init => witness.initialize(),
        Command::Serve(listen) => listen.run(witness.router()?, pending()).await,
    }
}
