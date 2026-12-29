use actual_trash_keys::VerifyingKey87;
use actual_trash_server::{
    https::{self, Result},
    provision,
};
use axum::Router;
use clap::Args;
use std::{
    fs::{self, File},
    net::SocketAddr,
    path::PathBuf,
};
use tokio::{net::TcpListener, signal};
use verified_garbage::mldsa87::SigningKey87;
use zeroize::Zeroizing;

#[derive(Args)]
pub struct Signer {
    /// Path to the raw 32-byte ML-DSA-87 signing seed.
    #[arg(long)]
    signing_seed: PathBuf,
    /// Require the seed to match this pinned raw verification key.
    #[arg(long)]
    signing_vk: Option<PathBuf>,
}

impl Signer {
    pub fn load(&self) -> Result<SigningKey87> {
        let pin = self
            .signing_vk
            .as_ref()
            .map(|path| provision::verifying_key(File::open(path)?))
            .transpose()?;
        provision::signing_key(File::open(&self.signing_seed)?, pin.as_ref())
    }
}

pub fn binding(value: &str) -> Result<(VerifyingKey87, &str)> {
    let (path, destination) = value
        .split_once('=')
        .filter(|(_, dest)| !dest.is_empty())
        .ok_or("expected verifying-key-file=destination")?;
    Ok((provision::verifying_key(File::open(path)?)?, destination))
}

#[derive(Args)]
pub struct Listen {
    #[arg(long)]
    listen: SocketAddr,
    /// PEM certificate chain, leaf first.
    #[arg(long)]
    tls_cert: PathBuf,
    /// PEM private key for HTTPS, separate from the protocol signer.
    #[arg(long)]
    tls_key: PathBuf,
    /// Optional literal path prefix, e.g. /keys.
    #[arg(long, default_value = "")]
    base_path: String,
}

impl Listen {
    pub async fn run(self, router: Router, worker: impl Future<Output = ()>) -> Result<()> {
        let tls = https::acceptor(
            &fs::read(self.tls_cert)?,
            &Zeroizing::new(fs::read(self.tls_key)?),
        )?;
        let router = if self.base_path.is_empty() {
            router
        } else {
            if !self.base_path.starts_with('/')
                || self.base_path[1..].split('/').any(|p| {
                    p.is_empty()
                        || p == "."
                        || p == ".."
                        || !p
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
                })
            {
                return Err("invalid literal base path".into());
            }
            Router::new().nest(&self.base_path, router)
        };
        #[cfg(unix)]
        let mut term = signal::unix::signal(signal::unix::SignalKind::terminate())?;
        let stop = async {
            #[cfg(unix)]
            tokio::select! {
                _ = signal::ctrl_c() => (),
                _ = term.recv() => (),
            }
            #[cfg(not(unix))]
            let _ = signal::ctrl_c().await;
        };
        let listener = TcpListener::bind(self.listen).await?;
        eprintln!(
            "listening on https://{}{}",
            listener.local_addr()?,
            self.base_path
        );
        tokio::select! {
            result = https::serve(listener, tls, router, stop) => result?,
            _ = worker => return Err("publication worker stopped".into()),
        }
        Ok(())
    }
}
