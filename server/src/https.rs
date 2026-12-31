//! Bounded HTTP/1.1, HTTP/2 and HTTP/3 connections for key distribution services.
mod http3;
use actual_trash_https::Progress;
pub use actual_trash_https::{Endpoint, Result, SubmissionToken, connector};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use hyper::{
    body::{Body as HttpBody, Frame, SizeHint},
    service::service_fn,
};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    server::conn::auto,
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{oneshot, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

const CONNECTIONS: usize = 128;
const STREAMS: u32 = 16;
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

/// Bind both transports before announcing readiness. Plaintext uses only TCP.
pub struct Listener {
    tcp: TcpListener,
    tls: Option<TlsAcceptor>,
    quic: Option<quinn::Endpoint>,
}

impl Listener {
    pub async fn bind(addr: SocketAddr, tls: Option<TlsAcceptor>) -> io::Result<Self> {
        // An ephemeral TCP port may already be in use by a UDP socket.
        let mut attempts = 8;
        loop {
            let tcp = TcpListener::bind(addr).await?;
            match Self::new(tcp, tls.clone()) {
                Err(e)
                    if addr.port() == 0 && attempts > 1 && e.kind() == io::ErrorKind::AddrInUse =>
                {
                    attempts -= 1
                }
                result => return result,
            }
        }
    }

    fn new(tcp: TcpListener, tls: Option<TlsAcceptor>) -> io::Result<Self> {
        let addr = tcp.local_addr()?;
        let quic = tls.as_ref().map(|tls| http3::bind(addr, tls)).transpose()?;
        Ok(Self { tcp, tls, quic })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    /// Bound TCP and QUIC connections together and drain accepted requests on shutdown.
    pub async fn serve(self, router: Router, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let Self {
            tcp: listener,
            tls,
            quic,
        } = self;
        let mut tasks = JoinSet::new();
        let (stop, _) = watch::channel(());
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                Some(result) = tasks.join_next(), if !tasks.is_empty() => result?,
                Some(incoming) = async { quic.as_ref()?.accept().await }, if quic.is_some() && tasks.len() < CONNECTIONS => {
                    tasks.spawn(http3::serve(incoming, router.clone(), stop.subscribe()));
                }
                conn = listener.accept(), if tasks.len() < CONNECTIONS => {
                    let (tcp, peer) = conn?;
                    tasks.spawn(accept_tcp(tcp, peer, tls.clone(), router.clone(), stop.subscribe()));
                }
            }
        }
        drop(listener);
        drop(stop);
        if let Some(endpoint) = &quic {
            endpoint.set_server_config(None);
        }
        while let Some(result) = tasks.join_next().await {
            result?;
        }
        if let Some(endpoint) = quic {
            endpoint.close(0u32.into(), b"shutdown");
            let _ = timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
        }
        Ok(())
    }
}

/// Start with an already bound TCP socket, adding UDP on its port for HTTPS.
pub async fn serve(
    listener: TcpListener,
    tls: impl Into<Option<TlsAcceptor>>,
    router: Router,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    Listener::new(listener, tls.into())?
        .serve(router, shutdown)
        .await
}

async fn accept_tcp(
    tcp: TcpStream,
    peer: SocketAddr,
    tls: Option<TlsAcceptor>,
    router: Router,
    mut stopping: watch::Receiver<()>,
) {
    let mut builder = auto::Builder::new(StreamExecutor);
    builder
        .http1()
        .max_buf_size(32768)
        .timer(TokioTimer::new())
        .header_read_timeout(HANDSHAKE);
    builder
        .http2()
        .max_concurrent_streams(STREAMS)
        .max_header_list_size(32768);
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
}

// Hyper runs each HTTP/2 stream on its executor. Bound the entire stream
// future because flow control can stop Hyper polling the response body.
#[derive(Clone)]
struct StreamExecutor;

tokio::task_local! {
    static STREAM: Progress;
}

impl<F: Future<Output = ()> + Send + 'static> hyper::rt::Executor<F> for StreamExecutor {
    fn execute(&self, stream: F) {
        let progress = Progress::new(REQUEST);
        tokio::spawn(STREAM.scope(progress.clone(), async move {
            let _ = progress.run(stream).await;
        }));
    }
}

// Hyper can finish its stream future with the last DATA frame still queued
// behind flow control. Delay EOF until that frame releases the allocation
// (and any reader permit) so the stream deadline still covers that wait.
struct LastFrame {
    data: Bytes,
    _sent: oneshot::Sender<()>,
}

impl AsRef<[u8]> for LastFrame {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

struct StreamBody<B> {
    body: B,
    sent: Option<oneshot::Receiver<()>>,
}

impl<B: HttpBody<Data = Bytes> + Unpin> HttpBody for StreamBody<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, B::Error>>> {
        if let Some(sent) = &mut self.sent {
            let _ = ready!(Pin::new(sent).poll(cx));
            return Poll::Ready(None);
        }
        let Some(frame) = ready!(Pin::new(&mut self.body).poll_frame(cx)) else {
            return Poll::Ready(None);
        };
        let frame = frame?;
        let frame = if self.body.is_end_stream() {
            frame.map_data(|data| {
                let (tx, rx) = oneshot::channel();
                self.sent = Some(rx);
                Bytes::from_owner(LastFrame { data, _sent: tx })
            })
        } else {
            frame
        };
        Poll::Ready(Some(Ok(frame)))
    }

    fn is_end_stream(&self) -> bool {
        self.sent.is_none() && self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

async fn serve_tcp(
    builder: auto::Builder<StreamExecutor>,
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    peer: SocketAddr,
    router: Router,
    mut stopping: watch::Receiver<()>,
) {
    let idle = Progress::new(IDLE);
    let activity = idle.clone();
    let service = service_fn(move |request: Request<hyper::body::Incoming>| {
        let router = router.clone();
        let activity = activity.clone();
        async move {
            activity.restart();
            let request = request.map(|body| Body::new(activity.track(body)));
            let response = dispatch(router, peer, request).await;
            activity.restart();
            let stream = STREAM.try_with(Clone::clone).ok();
            Ok::<_, std::convert::Infallible>(response.map(|body| {
                let body = match stream {
                    Some(progress) => {
                        progress.restart();
                        Body::new(StreamBody {
                            body: progress.track(body),
                            sent: None,
                        })
                    }
                    None => body,
                };
                activity.track(body)
            }))
        }
    });
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    tokio::select! {
        _ = idle.run(&mut connection) => return,
        _ = stopping.changed() => (),
    }
    connection.as_mut().graceful_shutdown();
    let _ = timeout(REQUEST, connection).await;
}

async fn dispatch(router: Router, peer: SocketAddr, mut request: Request) -> Response {
    request.extensions_mut().insert(peer.ip());
    request.extensions_mut().insert(peer);
    // Each multiplexed request must make progress independently.
    let progress = STREAM
        .try_with(Clone::clone)
        .unwrap_or_else(|_| Progress::new(REQUEST));
    let request = request.map(|body| Body::new(progress.track(body)));
    match progress.run(router.oneshot(request)).await {
        Ok(Ok(response)) => response,
        Err(_) => (StatusCode::REQUEST_TIMEOUT, [("cache-control", "no-store")]).into_response(),
    }
}

#[cfg(test)]
mod tests;
