#![forbid(unsafe_code)]
#[expect(dead_code, reason = "the directory uses only the shared listener")]
mod common;

use actual_trash_https::{Endpoint, TlsConnector, connector};
use actual_trash_server::{
    provision::{self, Result},
    storage::directory::{Config, Replica, router},
};
use clap::{Parser, Subcommand};
use std::{
    fs::{self, File},
    io::{self, Write},
    num::NonZeroU32,
    path::PathBuf,
    time::Duration,
};

/// Replicate a witnessed Actual Trash log and serve verified directory data.
#[derive(Parser)]
struct Args {
    /// Local directory database.
    #[arg(long)]
    db: PathBuf,
    /// Raw log verification key.
    #[arg(long)]
    log_key: PathBuf,
    /// Repeat for every pinned witness verification key.
    #[arg(long, required = true, value_name = "KEY_FILE")]
    witness: Vec<PathBuf>,
    /// Required number of witness signatures.
    #[arg(long)]
    threshold: usize,
    /// Maximum number of faulty witnesses.
    #[arg(long, default_value_t = 0)]
    faults: usize,
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Args)]
struct Upstream {
    /// Log base URL. Use http:// only for trusted development networks.
    #[arg(long)]
    log_url: Endpoint,
    /// PEM trust anchors for the log. Required for HTTPS.
    #[arg(long)]
    ca: Option<PathBuf>,
}

impl Upstream {
    fn tls(&self) -> Result<Option<TlsConnector>> {
        if self.log_url.is_https() {
            let ca = self.ca.as_ref().ok_or("HTTPS log requires --ca")?;
            Ok(Some(connector(&fs::read(ca)?)?))
        } else {
            if self.ca.is_some() {
                return Err("--ca requires an HTTPS log".into());
            }
            eprintln!("warning: development HTTP trusts the network to reach the log");
            Ok(None)
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Create an empty directory bound to the pinned keys and policy.
    Init,
    /// Report the serving checkpoint and any replay halt while stopped.
    Status,
    /// Replay the exact halted target from the last fully verified state.
    Recover(Upstream),
    /// Poll the log independently and serve the latest complete snapshot.
    Serve {
        #[command(flatten)]
        listen: common::Listen,
        #[command(flatten)]
        upstream: Upstream,
        /// Seconds between checkpoint polls.
        #[arg(long, default_value = "5")]
        interval_seconds: NonZeroU32,
    },
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let args = Args::parse();
    let config = Config {
        db: args.db,
        log: provision::verifying_key(File::open(args.log_key)?)?,
        witnesses: args
            .witness
            .iter()
            .map(|path| provision::verifying_key(File::open(path)?))
            .collect::<Result<_>>()?,
        threshold: args.threshold,
        faults: args.faults,
    };
    match args.command {
        Command::Init => config.initialize()?,
        Command::Status => {
            let replica = Replica::open(config)?;
            let serving = replica.reader().current()?.map_or_else(
                || "none".to_owned(),
                |snapshot| snapshot.body().tree_size().to_string(),
            );
            let mut out = io::stdout().lock();
            match replica.halted()? {
                Some((target, start)) => writeln!(
                    out,
                    "serving={serving} halted=true target={} batch_start={start}",
                    target.tree_size()
                )?,
                None => writeln!(out, "serving={serving} halted=false")?,
            }
        }
        Command::Recover(upstream) => {
            let tls = upstream.tls()?;
            Replica::open(config)?
                .recover(upstream.log_url, tls)
                .await?;
        }
        Command::Serve {
            listen,
            upstream,
            interval_seconds,
        } => {
            let tls = upstream.tls()?;
            let replica = Replica::open(config)?;
            let interval = Duration::from_secs(interval_seconds.get().into());
            listen
                .run(
                    router(replica.reader()),
                    replica.run(upstream.log_url, tls, interval),
                )
                .await?;
        }
    }
    Ok(())
}
