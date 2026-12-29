//! Direct TLS 1.3 requests for the Keys protocol. Each request has its own
//! verified connection and deadline, including consumption of the body.
#![forbid(unsafe_code)]

mod token;
pub use token::SubmissionToken;

use http_body_util::{BodyExt, Full, Limited};
use hyper::http::{
    HeaderMap,
    header::{CONTENT_ENCODING, CONTENT_TYPE},
};
use hyper::{
    Request, Response, Uri,
    body::{Bytes, Incoming},
    http::uri::Authority,
};
use hyper_util::rt::TokioIo;
use rustls_verified_garbage::DEFAULT_TLS13_PROVIDER;
use std::{str::FromStr, sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::timeout};
pub use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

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
    let config = ClientConfig::builder(Arc::new(DEFAULT_TLS13_PROVIDER))
        .with_root_certificates(store)
        .with_no_client_auth()?;
    Ok(TlsConnector::from(Arc::new(config)))
}

/// One HTTPS base URL, optionally mounted under a path prefix.
#[derive(Clone, Debug)]
pub struct Endpoint {
    authority: Authority,
    name: ServerName<'static>,
    prefix: String,
}

impl FromStr for Endpoint {
    type Err = Box<dyn std::error::Error + Send + Sync>;

    fn from_str(raw: &str) -> Result<Self> {
        let uri: Uri = raw.parse()?;
        let authority = uri.authority().ok_or("missing HTTPS authority")?;
        if !raw.starts_with("https://")
            || raw.ends_with('/')
            || raw.contains(['?', '#'])
            || authority.as_str().contains('@')
            || (authority.as_str() != authority.host()
                && !matches!(authority.port_u16(), Some(1..)))
        {
            return Err(
                "expected an HTTPS base URL without userinfo, trailing slash, query or fragment"
                    .into(),
            );
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let name = ServerName::try_from(host.to_owned())?;
        let prefix = uri.path().trim_end_matches('/').to_owned();
        Ok(Self {
            authority: authority.clone(),
            name,
            prefix,
        })
    }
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
        self.request(tls, request, |response| async move {
            let (parts, body) = response.into_parts();
            let bytes = Limited::new(body, limit).collect().await?.to_bytes();
            Ok(Response::from_parts(parts, bytes))
        })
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
            result = connection => {
                result?;
                exchange.await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_urls() {
        for bad in [
            "http://example.com",
            "https://host/",
            "https://host/a/",
            "https://host?",
            "https://host#fragment",
            "https://host/path?x",
            "https://user@host",
            "https://host:bad",
            "https://host:65536",
            "https://host:0",
            "https://host:",
        ] {
            assert!(bad.parse::<Endpoint>().is_err(), "{bad}");
        }
        for url in [
            "https://example.com",
            "https://[::1]:8443/a",
            "https://127.0.0.1/keys",
        ] {
            url.parse::<Endpoint>().unwrap();
        }
    }
}
