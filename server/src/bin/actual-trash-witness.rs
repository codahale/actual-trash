#![forbid(unsafe_code)]
mod common;

use actual_trash_keys::Identity;
use actual_trash_server::{
    provision::{self, Result},
    validating::{Config, MAX_RECORD_BYTES, Service},
};
use clap::{Parser, Subcommand};
use std::{
    fs::File,
    future::pending,
    io::{self, Read, Write},
    path::PathBuf,
};

/// Validate directory transitions and cosign durable checkpoints.
#[derive(Parser)]
struct Args {
    /// Raw 32-byte witness seed.
    #[arg(long)]
    signing_seed: PathBuf,
    /// Require the witness seed to match this raw verification key.
    #[arg(long)]
    signing_vk: Option<PathBuf>,
    /// Directory for rollback records outside the primary restore domain.
    #[arg(long)]
    checkpoint_dir: PathBuf,
    /// Pinned log and primary state. Repeat to serve multiple logs.
    #[arg(long, required = true, value_name = "KEY_FILE=STATE")]
    log: Vec<String>,
    /// Complete pinned witness set, including this witness.
    #[arg(long, required = true, value_name = "KEY_FILE")]
    witness: Vec<PathBuf>,
    #[arg(long)]
    threshold: usize,
    #[arg(long, default_value_t = 0)]
    faults: usize,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize only after independently establishing first use of this witness and log pair.
    Init,
    /// Serve provisioned logs and retain durable signing halts.
    Serve(common::Listen),
    /// Write the complete local record to stdout while stopped.
    Export,
    /// Restore independently confirmed latest state for a halted pair.
    /// If the latest record cannot be established, retire this key.
    Restore {
        #[arg(long)]
        confirmed_record: PathBuf,
    },
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let args = Args::parse();
    let key = common::signer(&args.signing_seed, args.signing_vk.as_deref())?;
    let witnesses = args
        .witness
        .iter()
        .map(|p| provision::verifying_key(File::open(p)?))
        .collect::<Result<Vec<_>>>()?;
    let configs = args
        .log
        .iter()
        .map(|value| {
            let (log, primary) = common::binding(value)?;
            Ok(Config {
                independent: args.checkpoint_dir.join(Identity::from(&log).to_string()),
                primary: PathBuf::from(primary),
                log,
                witnesses: witnesses.clone(),
                threshold: args.threshold,
                faults: args.faults,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let one = || -> Result<&Config> {
        let [config] = configs.as_slice() else {
            return Err("specify exactly one log for this operation".into());
        };
        Ok(config)
    };
    match args.command {
        Command::Init => one()?.initialize(key.verifying_key())?,
        Command::Export => io::stdout()
            .lock()
            .write_all(&one()?.export(key.verifying_key())?)?,
        Command::Restore { confirmed_record } => {
            let mut bytes = Vec::new();
            File::open(confirmed_record)?
                .take(MAX_RECORD_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_RECORD_BYTES {
                return Err("oversized witness record".into());
            }
            one()?.restore(key.verifying_key(), &bytes)?;
        }
        Command::Serve(listen) => {
            listen
                .run(Service::open(key, configs)?.router(), pending())
                .await?;
        }
    }
    Ok(())
}
