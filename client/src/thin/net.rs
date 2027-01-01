//! Direct requests to the pinned log for submissions and a selected
//! directory for all reads (§§7.1, 7.3, 7.5).

use super::{Deployment, Error, Hash, Result};
use actual_trash_https::{
    BINARY, Endpoint, Incoming, Session, SubmissionToken, TlsConnector, Transfer, binary, connector,
};
use actual_trash_keys::Event;
use http_body_util::BodyExt;
use hyper::{
    Request, Response, StatusCode,
    body::Bytes,
    header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE},
};

/// Transport for a single deployment. A refresh selects one directory and
/// keeps the same session for checkpoint selection and all dependent reads.
pub struct Network {
    binding: Hash,
    log: Endpoint,
    directories: Vec<Endpoint>,
    tls: Option<TlsConnector>,
    token: Option<SubmissionToken>,
}

impl Network {
    /// PEM trust anchors are required if any endpoint uses HTTPS.
    pub fn new(deployment: &Deployment<'_>, roots: &[u8]) -> Result<Self> {
        let binding = deployment.binding()?;
        let parse = |url: &str| url.parse::<Endpoint>().map_err(|_| Error::Configuration);
        let log = parse(deployment.log.1)?;
        let directories = deployment
            .directories
            .iter()
            .map(|url| parse(url))
            .collect::<Result<Vec<_>>>()?;
        let tls = (log.is_https() || directories.iter().any(Endpoint::is_https))
            .then(|| connector(roots))
            .transpose()
            .map_err(Error::Transport)?;
        Ok(Self {
            binding,
            log,
            directories,
            tls,
            token: None,
        })
    }

    /// Only the configured log receives this submission credential.
    pub fn with_submission_token(mut self, token: SubmissionToken) -> Self {
        self.token = Some(token);
        self
    }

    fn check(&self, deployment: &Deployment<'_>) -> Result<()> {
        if deployment.binding()? != self.binding {
            return Err(Error::Configuration);
        }
        Ok(())
    }

    pub(super) fn directory(
        &self,
        deployment: &Deployment<'_>,
        index: usize,
    ) -> Result<Session<'_>> {
        self.check(deployment)?;
        Ok(self
            .directories
            .get(index)
            .ok_or(Error::Configuration)?
            .session(self.tls.as_ref()))
    }

    pub(super) async fn submit(&self, deployment: &Deployment<'_>, raw: &[u8]) -> Result<()> {
        self.check(deployment)?;
        let mut request = Request::post("/submit/event")
            .header(CONTENT_TYPE, BINARY)
            .body(Bytes::copy_from_slice(raw))
            .expect("fixed submission path");
        if let Some(token) = &self.token {
            token.attach(&mut request);
        }
        self.log
            .request(self.tls.as_ref(), request, |response| async move {
                Input::new(response, false)?.bounded(0).await.map(drop)
            })
            .await
            .map_err(Error::Transport)?
    }
}

pub(super) struct Input {
    body: Incoming,
    chunk: Bytes,
    declared: Option<u64>,
    received: u64,
    finished: bool,
}

impl Input {
    fn new(response: Response<Incoming>, read: bool) -> Result<Self> {
        if response.status() != StatusCode::OK {
            return Err(Error::Http(response.status().as_u16()));
        }
        let headers = response.headers();
        if headers.contains_key(CONTENT_RANGE)
            || headers.contains_key(CONTENT_ENCODING)
            || (read && !binary(headers))
        {
            return Err(Error::InvalidResponse);
        }
        let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
        let declared = if let Some(length) = lengths.next() {
            if lengths.next().is_some() || !length.as_bytes().iter().all(u8::is_ascii_digit) {
                return Err(Error::InvalidResponse);
            }
            Some(
                length
                    .to_str()
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .ok_or(Error::InvalidResponse)?,
            )
        } else {
            None
        };
        Ok(Self {
            body: response.into_body(),
            chunk: Bytes::new(),
            declared,
            received: 0,
            finished: false,
        })
    }

    /// Peek without consuming bytes. A complete event or opening may
    /// require an immediate protection before checking the rest of its
    /// response, including the final Content-Length comparison.
    pub(super) async fn eof(&mut self) -> Result<bool> {
        while self.chunk.is_empty() && !self.finished {
            let Some(frame) = self.body.frame().await else {
                self.finished = true;
                break;
            };
            if let Ok(data) = frame.map_err(Error::Transport)?.into_data() {
                self.received = self
                    .received
                    .checked_add(data.len() as u64)
                    .ok_or(Error::InvalidResponse)?;
                self.chunk = data;
            }
        }
        if self.finished && self.declared.is_some_and(|n| n != self.received) {
            return Err(Error::InvalidResponse);
        }
        Ok(self.finished)
    }

    /// Read exactly the requested field. Do not poll for a following byte.
    pub(super) async fn take(&mut self, n: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while out.len() < n {
            if self.eof().await? {
                return Err(Error::InvalidResponse);
            }
            let len = self.chunk.len().min(n - out.len());
            out.extend_from_slice(&self.chunk.split_to(len));
        }
        Ok(out)
    }

    pub(super) async fn field<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)
            .await?
            .try_into()
            .map_err(|_| Error::InvalidResponse)
    }

    pub(super) async fn peek(&mut self) -> Result<u8> {
        if self.eof().await? {
            return Err(Error::InvalidResponse);
        }
        Ok(self.chunk[0])
    }

    /// Read exactly one event so a revocation can take effect before any further read.
    pub(super) async fn event(&mut self) -> Result<Vec<u8>> {
        let len = Event::size_for_tag(self.peek().await?)?;
        self.take(len).await
    }

    async fn bounded(mut self, limit: usize) -> Result<Vec<u8>> {
        if self.declared.is_some_and(|n| n > limit as u64) {
            return Err(Error::InvalidResponse);
        }
        let mut out = Vec::new();
        while !self.eof().await? {
            if self.chunk.len() > limit - out.len() {
                return Err(Error::InvalidResponse);
            }
            out.extend_from_slice(&self.chunk);
            self.chunk = Bytes::new();
        }
        Ok(out)
    }
}

fn request(path: &str) -> Result<Request<Bytes>> {
    Request::get(path)
        .header(ACCEPT_ENCODING, "identity")
        .body(Bytes::new())
        .map_err(|_| Error::Configuration)
}

pub(super) async fn get(session: &Session<'_>, path: &str, limit: usize) -> Result<Vec<u8>> {
    session
        .request(request(path)?, |response| async move {
            Input::new(response, true)?.bounded(limit).await
        })
        .await
        .map_err(Error::Transport)?
}

pub(super) async fn start<'a>(session: &'a Session<'_>, path: &str) -> Result<Transfer<'a>> {
    session
        .start(request(path)?)
        .await
        .map_err(Error::Transport)
}

pub(super) async fn stream<T>(
    transfer: Transfer<'_>,
    consume: impl AsyncFnOnce(&mut Input) -> Result<T>,
) -> Result<T> {
    transfer
        .read(|response| async move {
            let mut input = Input::new(response, true)?;
            let value = consume(&mut input).await?;
            if !input.eof().await? {
                return Err(Error::InvalidResponse);
            }
            Ok(value)
        })
        .await
        .map_err(Error::Transport)?
}

#[cfg(any(test, feature = "fuzzing"))]
pub mod scenarios;
#[cfg(test)]
pub(super) mod tests;
