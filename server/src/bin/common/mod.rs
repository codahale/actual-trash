use actual_trash_keys::VerifyingKey87;
use actual_trash_server::https::{self, Result};
use axum::Router;
use clap::Args;
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use tokio::{net::TcpListener, signal};
use verified_garbage::mldsa87::SigningKey87;
use zeroize::Zeroizing;

pub fn signing_key(file: &Path) -> Result<SigningKey87> {
    let secret = Zeroizing::new(fs::read(file)?);
    let seed = secret
        .as_slice()
        .try_into()
        .map_err(|_| "expected a raw 32-byte ML-DSA-87 seed")?;
    SigningKey87::from_seed(seed).map_err(|_| "invalid ML-DSA-87 seed".into())
}

pub fn binding(value: &str) -> Result<(VerifyingKey87, &str)> {
    let (path, destination) = value
        .split_once('=')
        .filter(|(_, dest)| !dest.is_empty())
        .ok_or("expected verifying-key-file=destination")?;
    let data = fs::read(path)?;
    let key = data
        .as_slice()
        .try_into()
        .map_err(|_| "expected a raw 2592-byte ML-DSA-87 verifying key")?;
    Ok((VerifyingKey87::from_bytes(key), destination))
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
