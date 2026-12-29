//! TLS and bounded HTTP/1.1 connections for both server roles.
pub use actual_trash_https::{Endpoint, Result, SubmissionToken, connector};
use axum::Router;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use rustls_verified_garbage::DEFAULT_TLS13_PROVIDER;
use std::{io, sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::{Credentials, Identity, SingleCredential},
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use tower::Layer;

pub fn acceptor(chain: &[u8], key: &[u8]) -> Result<TlsAcceptor> {
    let provider = Arc::new(DEFAULT_TLS13_PROVIDER);
    let certs =
        CertificateDer::pem_slice_iter(chain).collect::<std::result::Result<Vec<_>, _>>()?;
    let credentials = Credentials::from_der(
        Arc::new(Identity::from_cert_chain(certs)?),
        PrivateKeyDer::from_pem_slice(key)?,
        &provider,
    )?;
    let config = ServerConfig::builder(provider)
        .with_no_client_auth()
        .with_server_credential_resolver(Arc::new(SingleCredential::from(credentials)))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Serve one request per connection. Bound handshakes, slow peers and the
/// number of open connections. On shutdown drain already accepted requests.
pub async fn serve(
    listener: TcpListener,
    tls: TlsAcceptor,
    router: Router,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            Some(result) = tasks.join_next(), if !tasks.is_empty() => result?,
            conn = listener.accept(), if tasks.len() < 128 => {
                let (tcp, peer) = conn?;
                let tls = tls.clone();
                let service = TowerToHyperService::new(axum::Extension(peer.ip()).layer(router.clone()));
                tasks.spawn(async move {
                    let _ = timeout(Duration::from_secs(30), async move {
                        let Ok(stream) = tls.accept(tcp).await else { return };
                        let _ = hyper::server::conn::http1::Builder::new()
                            .keep_alive(false)
                            .max_buf_size(32768)
                            .serve_connection(TokioIo::new(stream), service).await;
                    }).await;
                });
            }
        }
    }
    drop(listener);
    while let Some(result) = tasks.join_next().await {
        result?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::rustls::enums::ProtocolVersion;

    fn fixture(name: &str) -> Vec<u8> {
        let data = include_str!("../../vectors/https.txt")
            .lines()
            .find_map(|s| s.strip_prefix(&format!("{name} = ")))
            .unwrap();
        (0..data.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&data[i..i + 2], 16).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn verified_tls13_and_hostname_checks() {
        let server = acceptor(&fixture("chain"), &fixture("key")).unwrap();
        let client = connector(&fixture("ca")).unwrap();
        for host in ["localhost", "other.test"] {
            let (a, b) = tokio::io::duplex(32768);
            let (server, client) = tokio::join!(
                server.accept(a),
                client.connect(host.try_into().unwrap(), b)
            );
            if host == "localhost" {
                assert_eq!(
                    client.unwrap().get_ref().1.protocol_version(),
                    Some(ProtocolVersion::TLSv1_3)
                );
                server.unwrap();
            } else {
                assert!(client.is_err());
            }
        }
    }
}
