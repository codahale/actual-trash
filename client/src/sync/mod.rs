//! Explicit online operations for one pinned Keys deployment (KEYS.md §§7–8).
//!
//! Enable the `sync` feature and call these methods on a Tokio runtime.
//! The application owns the clock, storage, and signers. Nothing in the
//! offline [Messages](crate::Messages) API starts network traffic.
//!
//! A successful submission is only an admission receipt. Check
//! [Report::confirmed](actual_trash_keys::client::Report::confirmed) after
//! freshening for an exact pending Publish, and the logged identity state
//! for a Revoke. A lost reply may still mean the event was admitted.

#[cfg(not(feature = "fuzzing"))]
mod driver;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod driver;

#[cfg(test)]
#[path = "../../../keys/tests/support/mod.rs"]
pub mod key_events;
#[cfg(test)]
mod properties;
#[cfg(test)]
#[path = "../../tests/support/sync.rs"]
mod scenarios;
#[cfg(test)]
mod tests;

pub use actual_trash_https::{Endpoint, SubmissionToken};
use actual_trash_https::{Incoming, Session, TlsConnector, connector};
use actual_trash_keys::{
    Identity, Revocation,
    client::{Client, Pending},
};
#[cfg(feature = "store")]
pub(crate) async fn submit(net: &Network, raw: &[u8]) -> Result<Admission> {
    driver::submit(&net.operation(), raw).await
}
pub use driver::{Admission, Change, Error, Result, SyncReport, SyncResult};
use hyper::{Request, Response, body::Bytes};

/// Bind the log origin to the pinned log identity.
pub struct Network {
    id: Identity,
    log: Endpoint,
    tls: Option<TlsConnector>,
    token: Option<SubmissionToken>,
}

struct Operation<'a> {
    network: &'a Network,
    log: Session<'a>,
}

impl Network {
    fn operation(&self) -> Operation<'_> {
        Operation {
            network: self,
            log: self.log.session(self.tls.as_ref()),
        }
    }

    /// Supply the pinned log ID and its base URL. The PEM bundle authenticates
    /// TLS independently of the protocol keys. It can be empty for development HTTP.
    pub fn new(log: (Identity, Endpoint), roots: &[u8]) -> Result<Self> {
        let tls = log
            .1
            .is_https()
            .then(|| connector(roots))
            .transpose()
            .map_err(Error::Transport)?;
        Ok(Self {
            id: log.0,
            log: log.1,
            tls,
            token: None,
        })
    }

    /// Supply a credential for submissions to this log only.
    pub fn with_submission_token(mut self, token: SubmissionToken) -> Self {
        self.token = Some(token);
        self
    }

    fn check(&self, client: &Client<'_>) -> Result<()> {
        if self.id != client.log_id() || client.policy().witness_ids().any(|id| id == self.id) {
            return Err(Error::Configuration);
        }
        Ok(())
    }

    /// Verify the timestamped checkpoint and stream the missing events.
    /// `remaining` counts downloaded event tile bytes, including repeated
    /// bytes on full responses. Cached bytes, transport buffers and TLS
    /// overhead are excluded. Use `u64::MAX` for unmetered sync.
    ///
    /// Supply Unix seconds after checkpoint verification and again at commit,
    /// or None for unreliable time. Durably apply the entire change before
    /// returning true. Cancellation drops staged updates.
    /// Inspect the returned freshness and own-key alerts even on success.
    ///
    /// ```no_run
    /// use actual_trash_client::sync::{Change, Network, SyncResult};
    /// use actual_trash_keys::client::{Client, Freshness, Update};
    ///
    /// async fn refresh(
    ///     net: &Network, client: &mut Client<'_>, budget: &mut u64,
    ///     clock: impl FnMut() -> Option<u64>,
    ///     save_update: impl FnOnce(&Update) -> bool,
    ///     save_status: impl FnOnce(Freshness) -> bool,
    /// ) -> SyncResult {
    ///     net.freshen(client, budget, clock, |change| match change {
    ///         Change::Commit(_, delta) => save_update(delta),
    ///         Change::Deferred(status) => save_status(status),
    ///     }).await
    /// }
    /// ```
    pub async fn freshen(
        &self,
        client: &mut Client<'_>,
        remaining: &mut u64,
        now: impl FnMut() -> Option<u64>,
        persist: impl FnOnce(Change<'_>) -> bool,
    ) -> SyncResult {
        self.check(client)?;
        driver::freshen(&self.operation(), client, remaining, now, persist).await
    }

    /// Verify a signed own Publish and durably authorize its exact leaf
    /// before sending any bytes. The callback must also save the pending
    /// key material. Keep the record even if the request fails or is cancelled.
    pub async fn publish(
        &self,
        client: &mut Client<'_>,
        raw: &[u8],
        persist: impl FnOnce(Identity, &Pending) -> bool,
    ) -> Result<Admission> {
        self.check(client)?;
        driver::publish(&self.operation(), client, raw, persist).await
    }

    /// Verify and submit a raw Revoke without importing it locally.
    pub async fn revoke(&self, raw: &[u8]) -> Result<Admission> {
        driver::revoke(&self.operation(), raw).await
    }

    /// Submit an already verified certificate without importing it locally.
    pub async fn submit_revoke(&self, certificate: &Revocation<'_>) -> Result<Admission> {
        driver::submit(&self.operation(), certificate.as_bytes()).await
    }
}

impl driver::Transport for Operation<'_> {
    type Body = Incoming;

    async fn send<T, F: Future<Output = Result<T>>>(
        &self,
        mut request: Request<Bytes>,
        read: impl FnOnce(Response<Incoming>) -> F,
    ) -> Result<T> {
        if let Some(token) = &self.network.token {
            token.attach(&mut request);
        }
        let reply = self.log.request(request, read).await;
        reply.map_err(Error::Transport)?
    }
}
