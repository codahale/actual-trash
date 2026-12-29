//! TLS and bounded HTTP/1.1 connections for both server roles.
use axum::{
    Router,
    body::Bytes,
    http::{Request, Response, Uri, uri::Authority},
};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use rustls_verified_garbage::DEFAULT_TLS13_PROVIDER;
use std::{io, str::FromStr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        crypto::{Credentials, Identity, SingleCredential},
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    },
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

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
        timeout(Duration::from_secs(10), self.send(tls, request, limit)).await?
    }

    async fn send(
        &self,
        tls: &TlsConnector,
        request: Request<Bytes>,
        limit: usize,
    ) -> Result<Response<Bytes>> {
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
            let (parts, body) = response.into_parts();
            let bytes = Limited::new(body, limit).collect().await?.to_bytes();
            Ok(Response::from_parts(parts, bytes))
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
                let (tcp, _) = conn?;
                let tls = tls.clone();
                let service = TowerToHyperService::new(router.clone());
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
