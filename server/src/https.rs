//! Bounded HTTP/1.1 and HTTP/2 connections for both server roles.
pub use actual_trash_https::{Endpoint, Result, SubmissionToken, connector};
use axum::{
    Router,
    body::Body,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use hyper::service::service_fn;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Notify, watch},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

const HANDSHAKE: Duration = Duration::from_secs(10);
const REQUEST: Duration = Duration::from_secs(30);
const IDLE: Duration = Duration::from_secs(30);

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
    let (stop, _) = watch::channel(());
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            Some(result) = tasks.join_next(), if !tasks.is_empty() => result?,
            conn = listener.accept(), if tasks.len() < 128 => {
                let (tcp, peer) = conn?;
                let tls = tls.clone();
                let router = router.clone();
                let mut stopping = stop.subscribe();
                tasks.spawn(async move {
                    let mut builder = auto::Builder::new(TokioExecutor::new());
                    builder.http1().max_buf_size(32768).timer(TokioTimer::new()).header_read_timeout(HANDSHAKE);
                    builder.http2().max_concurrent_streams(16).max_header_list_size(32768);
                    let _ = tcp.set_nodelay(true);
                    if let Some(tls) = tls {
                        let stream = tokio::select! {
                            _ = stopping.changed() => return,
                            result = timeout(HANDSHAKE, tls.accept(tcp)) => match result {
                                Ok(Ok(stream)) => stream,
                                _ => return,
                            },
                        };
                        let builder = match stream.get_ref().1.alpn_protocol() {
                            Some(b"h2") => builder.http2_only(),
                            Some(b"http/1.1") | None => builder.http1_only(),
                            _ => return,
                        };
                        serve_tcp(builder, stream, peer, router, stopping).await;
                    } else {
                        serve_tcp(builder, tcp, peer, router, stopping).await;
                    }
                });
            }
        }
    }
    drop(listener);
    drop(stop);
    while let Some(result) = tasks.join_next().await {
        result?;
    }
    Ok(())
}

async fn serve_tcp(
    builder: auto::Builder<TokioExecutor>,
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    peer: SocketAddr,
    router: Router,
    mut stopping: watch::Receiver<()>,
) {
    let activity = Arc::new(Notify::new());
    let notify = activity.clone();
    let service = service_fn(move |request: Request<hyper::body::Incoming>| {
        let router = router.clone();
        let notify = notify.clone();
        async move {
            notify.notify_one();
            let response = dispatch(router, peer, request.map(Body::new)).await;
            notify.notify_one();
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    loop {
        tokio::select! {
            _ = &mut connection => return,
            _ = activity.notified() => continue,
            _ = sleep(IDLE) => return,
            _ = stopping.changed() => break,
        }
    }
    connection.as_mut().graceful_shutdown();
    let _ = timeout(REQUEST, connection).await;
}

async fn dispatch(router: Router, peer: SocketAddr, mut request: Request) -> Response {
    request.extensions_mut().insert(peer.ip());
    request.extensions_mut().insert(peer);
    match timeout(REQUEST, router.oneshot(request)).await {
        Ok(Ok(response)) => response,
        Err(_) => (StatusCode::REQUEST_TIMEOUT, [("cache-control", "no-store")]).into_response(),
    }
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
    async fn reuse_is_scoped_to_a_session_and_shutdown_closes_idle_connections() {
        use axum::{
            Extension,
            body::{Bytes, to_bytes},
            http::Version,
            routing::get,
        };
        use tokio::sync::oneshot;

        for version in [Version::HTTP_11, Version::HTTP_2] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url: Endpoint = format!("https://{}", listener.local_addr().unwrap())
                .parse()
                .unwrap();
            let mut config = acceptor(&fixture("chain"), &fixture("key"))
                .unwrap()
                .config()
                .as_ref()
                .clone();
            if version == Version::HTTP_11 {
                config.alpn_protocols.remove(0);
            }
            let client = connector(&fixture("ca")).unwrap();
            let router = Router::new().route(
                "/",
                get(|Extension(peer): Extension<SocketAddr>| async move { peer.to_string() }),
            );
            let (stop, wait) = oneshot::channel();
            let task = tokio::spawn(serve(
                listener,
                TlsAcceptor::from(Arc::new(config)),
                router,
                async { wait.await.unwrap() },
            ));
            let session = url.session(Some(&client));
            let read = |r: Response<hyper::body::Incoming>| async move {
                assert_eq!(r.version(), version);
                to_bytes(Body::new(r.into_body()), 100).await.unwrap()
            };
            let request = Request::<Bytes>::default;
            let first = session.request(request(), read).await.unwrap();
            assert_eq!(first, session.request(request(), read).await.unwrap());
            assert_ne!(
                first,
                url.request(Some(&client), request(), read).await.unwrap()
            );
            stop.send(()).unwrap();
            timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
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
