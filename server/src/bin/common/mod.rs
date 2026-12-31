use actual_trash_keys::VerifyingKey87;
use actual_trash_server::{https, provision};
use axum::{
    Router,
    http::{StatusCode, header::CACHE_CONTROL},
};
use clap::Args;
use std::{
    fs::{self, File},
    net::SocketAddr,
    path::{Path, PathBuf},
};
use tokio::signal;
use verified_garbage::mldsa87::SigningKey87;
use zeroize::Zeroizing;

pub fn signer(seed: &Path, pin: Option<&Path>) -> provision::Result<SigningKey87> {
    let pin = pin
        .map(|path| provision::verifying_key(File::open(path)?))
        .transpose()?;
    provision::signing_key(File::open(seed)?, pin.as_ref())
}

pub fn binding(value: &str) -> provision::Result<(VerifyingKey87, &str)> {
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
    /// Serve unencrypted HTTP on a trusted development network.
    #[arg(long, conflicts_with_all = ["tls_cert", "tls_key"])]
    plaintext: bool,
    /// PEM certificate chain, leaf first.
    #[arg(long, required_unless_present = "plaintext")]
    tls_cert: Option<PathBuf>,
    /// PEM private key for HTTPS, separate from the protocol signer.
    #[arg(long, required_unless_present = "plaintext")]
    tls_key: Option<PathBuf>,
    /// Optional literal path prefix, e.g. /keys.
    #[arg(long, default_value = "")]
    base_path: String,
}

impl Listen {
    pub async fn run(self, router: Router, worker: impl Future<Output = ()>) -> https::Result<()> {
        let tls = match (self.tls_cert, self.tls_key) {
            (Some(cert), Some(key)) => Some(https::acceptor(
                &fs::read(cert)?,
                &Zeroizing::new(fs::read(key)?),
            )?),
            (None, None) if self.plaintext => {
                eprintln!(
                    "warning: development HTTP exposes credentials and permits stale replays"
                );
                None
            }
            _ => return Err("expected both TLS files or --plaintext".into()),
        };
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
            Router::new()
                .nest(&self.base_path, router)
                .fallback(|| async { (StatusCode::NOT_FOUND, [(CACHE_CONTROL, "no-store")]) })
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
        let listener = https::Listener::bind(self.listen, tls).await?;
        eprintln!(
            "listening on {}://{}{}",
            if self.plaintext { "http" } else { "https" },
            listener.local_addr()?,
            self.base_path
        );
        tokio::select! {
            result = listener.serve(router, stop) => result?,
            _ = worker => return Err("background worker stopped".into()),
        }
        Ok(())
    }
}
