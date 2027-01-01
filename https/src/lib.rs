//! Direct Keys requests over TLS 1.3 or trusted development HTTP. Each
//! request deadline includes consumption of the response body.
//! Disable the default `transport` feature to validate HTTP(S) base URLs
//! without a runtime or TLS implementation.
#![forbid(unsafe_code)]

use http::{
    Uri,
    uri::{Authority, Scheme},
};
use rustls_pki_types::ServerName;
use std::str::FromStr;

#[cfg(feature = "transport")]
mod progress;
#[cfg(feature = "transport")]
pub use progress::Progress;
#[cfg(feature = "transport")]
mod token;
#[cfg(feature = "transport")]
mod transport;
#[cfg(feature = "transport")]
pub use token::SubmissionToken;
#[cfg(feature = "transport")]
pub use transport::{
    BINARY, Incoming, Session, TlsConnector, Transfer, binary, connector, http3_request_body,
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// A base URL, optionally mounted under a path prefix. An explicit `http://`
/// selects unauthenticated plaintext for development on a trusted network.
#[derive(Clone, Debug)]
#[cfg_attr(
    not(feature = "transport"),
    expect(dead_code, reason = "offline clients only validate endpoints")
)]
pub struct Endpoint {
    scheme: Scheme,
    authority: Authority,
    name: ServerName<'static>,
    prefix: String,
}

impl Endpoint {
    pub fn is_https(&self) -> bool {
        self.scheme == Scheme::HTTPS
    }
}

impl FromStr for Endpoint {
    type Err = Box<dyn std::error::Error + Send + Sync>;

    fn from_str(raw: &str) -> Result<Self> {
        let uri: Uri = raw.parse()?;
        let authority = uri.authority().ok_or("missing HTTP authority")?;
        let scheme = if raw.starts_with("https://") {
            Scheme::HTTPS
        } else if raw.starts_with("http://") {
            Scheme::HTTP
        } else {
            return Err("expected an HTTP or HTTPS base URL".into());
        };
        if raw.ends_with('/')
            || raw.contains(char::is_whitespace)
            || raw.contains(['?', '#'])
            || authority.as_str().contains('@')
            || (authority.as_str() != authority.host()
                && !matches!(authority.port_u16(), Some(1..)))
        {
            return Err(
                "expected a base URL without userinfo, trailing slash, query or fragment".into(),
            );
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let name = ServerName::try_from(host.to_owned())?;
        let prefix = uri.path().trim_end_matches('/').to_owned();
        Ok(Self {
            scheme,
            authority: authority.clone(),
            name,
            prefix,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_urls() {
        for bad in [
            "ftp://example.com",
            "http://host/",
            "http://host:0",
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
            "https://bad..host",
            "https://host/path with space",
        ] {
            assert!(bad.parse::<Endpoint>().is_err(), "{bad}");
        }
        for url in [
            "https://example.com",
            "http://127.0.0.1:9090/keys",
            "https://[::1]:8443/a",
            "https://127.0.0.1/keys",
        ] {
            url.parse::<Endpoint>().unwrap();
        }
    }
}
