use crate::{Endpoint, Result};
use http_body_util::{BodyExt, Full, Limited};
use hyper::http::{
    HeaderMap,
    header::{CONTENT_ENCODING, CONTENT_TYPE},
};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
};
use hyper_util::rt::TokioIo;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};
pub use tokio_rustls::TlsConnector;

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
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(store)
    .with_no_client_auth();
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
        self.request(tls, request, |response| bounded(response, limit))
            .await?
    }

    /// Process an incoming response within the connection deadline. The caller
    /// must bound the body before buffering it. Dropping the future closes TLS.
    pub async fn request<T, F: Future<Output = T>>(
        &self,
        tls: &TlsConnector,
        request: Request<Bytes>,
        read: impl FnOnce(Response<Incoming>) -> F,
    ) -> Result<T> {
        timeout(Duration::from_secs(10), self.send(tls, request, read)).await?
    }

    async fn send<T, F: Future<Output = T>>(
        &self,
        tls: &TlsConnector,
        request: Request<Bytes>,
        read: impl FnOnce(Response<Incoming>) -> F,
    ) -> Result<T> {
        let host = self
            .authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let tcp = TcpStream::connect((host, self.authority.port_u16().unwrap_or(443))).await?;
        let stream = tls.connect(self.name.clone(), tcp).await?;
        self.send_http1(stream, request, read).await
    }

    async fn send_http1<T, F: Future<Output = T>>(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin,
        request: Request<Bytes>,
        read: impl FnOnce(Response<Incoming>) -> F,
    ) -> Result<T> {
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        let (mut parts, bytes) = request.into_parts();
        parts.uri = format!("{}{}", self.prefix, parts.uri.path()).parse()?;
        parts
            .headers
            .insert("host", self.authority.as_str().parse()?);
        parts.headers.insert("connection", "close".parse()?);
        let exchange = async {
            let response = sender
                .send_request(Request::from_parts(parts, Full::new(bytes)))
                .await?;
            Ok(read(response).await)
        };
        // Drive the connection in this task so cancellation drops the socket.
        tokio::pin!(exchange);
        tokio::select! {
            result = &mut exchange => result,
            // Shutdown can fail after Hyper has delivered the response.
            // Let the exchange report any request, body or reader error.
            result = connection => match result {
                Err(e) if !e.is_shutdown() => Err(e.into()),
                _ => exchange.await,
            },
        }
    }
}

#[cfg(test)]
mod tests;
