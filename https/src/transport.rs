use crate::{Endpoint, Progress, Result};
use http_body_util::{BodyExt, Full, Limited, combinators::UnsyncBoxBody};
use hyper::body::Bytes;
use hyper::client::conn::{http1, http2};
use hyper::http::{
    HeaderMap,
    header::{CONTENT_ENCODING, CONTENT_TYPE},
};
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::task::JoinHandle;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};
pub use tokio_rustls::TlsConnector;

mod http3;
pub use http3::http3_request_body;

/// A streaming response with the same read limits on all HTTP versions.
pub type Incoming = UnsyncBoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

pub const BINARY: &str = "application/octet-stream";

/// Require a single binary media type and no content coding.
pub fn binary(headers: &HeaderMap) -> bool {
    let mut types = headers.get_all(CONTENT_TYPE).iter();
    types
        .next()
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(BINARY.as_bytes()))
        && types.next().is_none()
        && !headers.contains_key(CONTENT_ENCODING)
}

/// Only the supplied trust anchors are used. TLS always verifies the URL host.
pub fn connector(roots: &[u8]) -> Result<TlsConnector> {
    let mut store = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(roots) {
        store.add(cert?)?;
    }
    if store.is_empty() {
        return Err("empty TLS trust store".into());
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(store)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}

async fn bounded(response: Response<Incoming>, limit: usize) -> Result<Response<Bytes>> {
    let (parts, body) = response.into_parts();
    let bytes = Limited::new(body, limit).collect().await?.to_bytes();
    Ok(Response::from_parts(parts, bytes))
}

impl Endpoint {
    /// Make a single direct request with a bounded response. No redirects,
    /// proxy discovery, shared cache, or connection reuse.
    pub async fn exchange(
        &self,
        tls: &TlsConnector,
        request: Request<Bytes>,
        limit: usize,
    ) -> Result<Response<Bytes>> {
        self.request(Some(tls), request, |response| bounded(response, limit))
            .await?
    }

    /// Open a new connection, even if a session exists for this origin.
    pub async fn request<T, F: Future<Output = T>>(
        &self,
        tls: Option<&TlsConnector>,
        request: Request<Bytes>,
        read: impl FnOnce(Response<Incoming>) -> F,
    ) -> Result<T> {
        self.session(tls).request(request, read).await
    }

    /// Reuse a connection during a sequence of requests to this endpoint.
    pub fn session<'a>(&'a self, tls: Option<&'a TlsConnector>) -> Session<'a> {
        Session {
            endpoint: self,
            tls,
            idle: Mutex::new(None),
        }
    }

    async fn connect(&self, tls: Option<&TlsConnector>) -> Result<Connection> {
        let host = self
            .authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let port = self
            .authority
            .port_u16()
            .unwrap_or(if self.is_https() { 443 } else { 80 });
        if !self.is_https() {
            let tcp = TcpStream::connect((host, port)).await?;
            tcp.set_nodelay(true)?;
            return Connection::http2(tcp).await;
        }
        let tls = tls.ok_or("missing TLS trust anchors")?;
        let addresses: Vec<_> = tokio::net::lookup_host((host, port)).await?.collect();
        let address = *addresses.first().ok_or("no addresses for HTTPS origin")?;

        // Race authenticated handshakes only. No application bytes (including
        // credentials) are handed to either candidate until we have a winner.
        let quic = http3::connect(tls, host, address);
        let tcp = self.connect_tcp(tls, &addresses);
        tokio::pin!(quic, tcp);
        tokio::select! {
            biased;
            result = &mut quic => match result {
                Ok(conn) => Ok(conn),
                Err(_) => tcp.await,
            },
            result = &mut tcp => match result {
                Ok(conn) => Ok(conn),
                // A closed UDP port can remain silent after TCP has failed.
                Err(error) => match timeout(Duration::from_secs(1), quic).await {
                    Ok(Ok(conn)) => Ok(conn),
                    _ => Err(error),
                },
            },
        }
    }

    async fn connect_tcp(
        &self,
        tls: &TlsConnector,
        addresses: &[std::net::SocketAddr],
    ) -> Result<Connection> {
        let tcp = TcpStream::connect(addresses).await?;
        tcp.set_nodelay(true)?;
        let stream = tls.connect(self.name.clone(), tcp).await?;
        match stream.get_ref().1.alpn_protocol() {
            Some(b"h2") => Connection::http2(stream).await,
            Some(b"http/1.1") | None => Connection::http1(stream).await,
            _ => Err("unsupported HTTP protocol".into()),
        }
    }
}

/// One reusable connection for a single origin and trust configuration.
pub struct Session<'a> {
    endpoint: &'a Endpoint,
    tls: Option<&'a TlsConnector>,
    idle: Mutex<Option<Connection>>,
}

impl Session<'_> {
    /// Bound connection setup separately from the transfer. Upload and
    /// response body progress extend the deadline through the response reader.
    /// Cancellation or timeout drops the stream without replay.
    pub async fn request<T, F: Future<Output = T>>(
        &self,
        request: Request<Bytes>,
        read: impl FnOnce(Response<Incoming>) -> F,
    ) -> Result<T> {
        self.start(request).await?.read(read).await
    }

    /// Start a request whose response will be consumed in order with other
    /// requests. Keep HTTP/2 and HTTP/3 available for concurrent streams.
    pub async fn start(&self, request: Request<Bytes>) -> Result<Transfer<'_>> {
        let mut conn = timeout(Duration::from_secs(10), async {
            let previous = self.idle.lock().unwrap().take();
            if let Some(mut conn) = previous
                && conn.ready().await
            {
                return Ok(conn);
            }
            self.endpoint.connect(self.tls).await
        })
        .await??;
        if let Some(shared) = conn.share() {
            *self.idle.lock().unwrap() = Some(shared);
        }
        let progress = Progress::new(Duration::from_secs(30));
        let request = request.map(|bytes| progress.track(Full::new(bytes)).boxed_unsync());
        let response = progress.run(conn.send(self.endpoint, request)).await??;
        progress.restart();
        Ok(Transfer {
            response,
            progress,
            conn,
            idle: &self.idle,
        })
    }
}

/// A response with a live connection and its original progress deadline.
pub struct Transfer<'a> {
    response: Response<Incoming>,
    progress: Progress,
    conn: Connection,
    idle: &'a Mutex<Option<Connection>>,
}

impl Transfer<'_> {
    pub async fn read<T, F: Future<Output = T>>(
        self,
        read: impl FnOnce(Response<Incoming>) -> F,
    ) -> Result<T> {
        let body = self
            .response
            .map(|body| self.progress.track(body).boxed_unsync());
        let result = self.progress.run(read(body)).await?;
        if matches!(self.conn.sender, Sender::Http1(_)) {
            *self.idle.lock().unwrap() = Some(self.conn);
        }
        Ok(result)
    }
}

type Upload = UnsyncBoxBody<Bytes, Infallible>;

enum Sender {
    Http1(http1::SendRequest<Upload>),
    Http2(http2::SendRequest<Upload>),
    Http3(http3::Sender),
}

struct Connection {
    sender: Sender,
    driver: Arc<Driver>,
}

struct Driver(JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Connection {
    fn start(sender: Sender, driver: impl Future + Send + 'static) -> Self {
        // Hyper delivers request and body errors to the reader. A subsequent
        // socket shutdown error cannot invalidate a complete response.
        let driver = tokio::spawn(async move {
            let _ = driver.await;
        });
        Self {
            sender,
            driver: Arc::new(Driver(driver)),
        }
    }

    fn share(&self) -> Option<Self> {
        let sender = match &self.sender {
            Sender::Http1(_) => return None,
            Sender::Http2(sender) => Sender::Http2(sender.clone()),
            Sender::Http3(sender) => Sender::Http3(sender.clone()),
        };
        Some(Self {
            sender,
            driver: self.driver.clone(),
        })
    }

    async fn http1(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Result<Self> {
        let (sender, driver) = http1::handshake(TokioIo::new(stream)).await?;
        Ok(Self::start(Sender::Http1(sender), driver))
    }

    async fn http2(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Result<Self> {
        let (sender, driver) = http2::Builder::new(TokioExecutor::new())
            .max_header_list_size(32768)
            .handshake(TokioIo::new(stream))
            .await?;
        Ok(Self::start(Sender::Http2(sender), driver))
    }

    async fn ready(&mut self) -> bool {
        match &mut self.sender {
            Sender::Http1(sender) => sender.ready().await.is_ok(),
            Sender::Http2(sender) => sender.ready().await.is_ok(),
            Sender::Http3(sender) => sender.ready() && !self.driver.0.is_finished(),
        }
    }

    async fn send(
        &mut self,
        endpoint: &Endpoint,
        request: Request<Upload>,
    ) -> Result<Response<Incoming>> {
        let (mut parts, body) = request.into_parts();
        let path = format!("{}{}", endpoint.prefix, parts.uri.path());
        if matches!(self.sender, Sender::Http1(_)) {
            parts.uri = path.parse()?;
            parts
                .headers
                .insert("host", endpoint.authority.as_str().parse()?);
        } else {
            parts.uri = http::Uri::builder()
                .scheme(endpoint.scheme.clone())
                .authority(endpoint.authority.clone())
                .path_and_query(path)
                .build()?;
        }
        let response = match &mut self.sender {
            Sender::Http1(sender) => {
                sender
                    .send_request(Request::from_parts(parts, body))
                    .await?
            }
            Sender::Http2(sender) => {
                sender
                    .send_request(Request::from_parts(parts, body))
                    .await?
            }
            Sender::Http3(sender) => return sender.send(parts, body).await,
        };
        Ok(response.map(|body| body.map_err(Into::into).boxed_unsync()))
    }
}

#[cfg(test)]
mod tests;
