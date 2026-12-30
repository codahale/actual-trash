//! Bounded HTTP/1.1 and HTTP/2 connections for both server roles.
pub use actual_trash_https::{Endpoint, Result, SubmissionToken, connector};
use axum::Router;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
    service::TowerToHyperService,
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{io, sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};
use tokio_rustls::TlsAcceptor;
use tower::Layer;

pub fn acceptor(chain: &[u8], key: &[u8]) -> Result<TlsAcceptor> {
    let certs =
        CertificateDer::pem_slice_iter(chain).collect::<std::result::Result<Vec<_>, _>>()?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(certs, PrivateKeyDer::from_pem_slice(key)?)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Pass no acceptor for a plaintext development listener. Bound handshakes and the
/// number of open connections. On shutdown drain already accepted requests.
pub async fn serve(
    listener: TcpListener,
    tls: impl Into<Option<TlsAcceptor>>,
    router: Router,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let tls = tls.into();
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
                        let mut builder = auto::Builder::new(TokioExecutor::new());
                        builder.http1().keep_alive(false).max_buf_size(32768);
                        builder.http2().max_concurrent_streams(16).max_header_list_size(32768);
                        let _ = tcp.set_nodelay(true);
                        if let Some(tls) = tls {
                            let Ok(stream) = tls.accept(tcp).await else { return };
                            let builder = match stream.get_ref().1.alpn_protocol() {
                                Some(b"h2") => builder.http2_only(),
                                Some(b"http/1.1") | None => builder.http1_only(),
                                _ => return,
                            };
                            let _ = builder.serve_connection(TokioIo::new(stream), service).await;
                        } else {
                            let _ = builder.serve_connection(TokioIo::new(tcp), service).await;
                        }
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
    use rustls::{NamedGroup, ProtocolVersion};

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
                let stream = server.unwrap();
                assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                assert_eq!(
                    stream
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .unwrap()
                        .name(),
                    NamedGroup::X25519MLKEM768
                );
            } else {
                assert!(client.is_err());
            }
        }
    }
}
