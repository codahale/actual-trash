//! Direct TLS 1.3 requests for the Keys protocol. Each request has its own
//! verified connection and deadline, including consumption of the body.
//! Disable the default `transport` feature to validate HTTPS base URLs
//! without a runtime or TLS implementation.
#![forbid(unsafe_code)]

use http::{Uri, uri::Authority};
use rustls_pki_types::ServerName;
use std::str::FromStr;

#[cfg(feature = "transport")]
mod token;
#[cfg(feature = "transport")]
mod transport;
#[cfg(feature = "transport")]
pub use token::SubmissionToken;
#[cfg(feature = "transport")]
pub use transport::{BINARY, TlsConnector, binary, connector};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// One HTTPS base URL, optionally mounted under a path prefix.
#[derive(Clone, Debug)]
#[cfg_attr(
    not(feature = "transport"),
    expect(dead_code, reason = "offline clients only validate endpoints")
)]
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
            || raw.contains(char::is_whitespace)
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
            "https://bad..host",
            "https://host/path with space",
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
