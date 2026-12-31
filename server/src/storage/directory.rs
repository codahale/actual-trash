//! Independent directory replication and local-only serving (§§6.4, 7.5).

mod fetch;
mod http;
use super::replay::{Batch, Mode};
use actual_trash_https::{Endpoint, Session, TlsConnector};
use actual_trash_keys::tlog::Frontier;
use axum::body::Bytes;
#[cfg(not(test))]
use tokio::time::sleep;

#[cfg(test)]
tokio::task_local! {
    static SCHEDULE: tokio::sync::mpsc::UnboundedSender<Duration>;
}

#[cfg(test)]
fn sleep(delay: Duration) -> tokio::time::Sleep {
    let _ = SCHEDULE.try_with(|tx| tx.send(delay));
    tokio::time::sleep(delay)
}

use super::{Owned, Reader, Role, Store, recover_progress};
use crate::{Error, Result, https};
use actual_trash_keys::{
    VerifyingKey87,
    certificate::{Body, Pins},
};
pub use http::router;
use redb::ReadableDatabase;
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};

#[derive(Clone)]
pub struct Config {
    pub db: PathBuf,
    pub log: VerifyingKey87,
    pub witnesses: Vec<VerifyingKey87>,
    pub threshold: usize,
    pub faults: usize,
}

impl Config {
    fn pins(&self) -> Result<Pins<'_>> {
        Ok(Pins::new(
            &self.log,
            &self.witnesses,
            self.threshold,
            self.faults,
        )?)
    }

    pub fn initialize(&self) -> Result<()> {
        Store::create(&self.db, Role::Directory, self.pins()?)?;
        Ok(())
    }
}

pub struct Replica {
    config: Arc<Config>,
    owned: Arc<Owned>,
    revalidate: bool,
}

impl Replica {
    pub fn open(config: Config) -> Result<Self> {
        let store = Store::open(&config.db, Role::Directory, config.pins()?)?;
        let owned = store.owned;
        Ok(Self {
            config: Arc::new(config),
            owned,
            // A previous poll can have stopped during retry backoff, even
            // before its first private commit. Keep this across idle polls.
            revalidate: true,
        })
    }

    fn store(&self) -> Result<Store<'_>> {
        Ok(Store {
            owned: self.owned.clone(),
            role: Role::Directory,
            pins: self.config.pins()?,
        })
    }

    pub fn reader(&self) -> Reader {
        Reader(self.owned.clone())
    }
}

pub(super) fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| Error::Configuration)?
        .as_secs())
}

impl Replica {
    pub fn halted(&self) -> Result<Option<(Body, u64)>> {
        Ok(self
            .store()?
            .failure()?
            .map(|(body, start, _)| (body, start)))
    }
}

struct Cursor {
    base: Body,
    frontier: Frontier,
    saved: Option<Bytes>,
}

impl Replica {
    // Only the worker constructs a writer. HTTP handlers have a Reader.
    async fn local<T: Send + 'static>(
        &mut self,
        op: impl FnOnce(&mut Store<'_>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let replica = Self {
            config: self.config.clone(),
            owned: self.owned.clone(),
            revalidate: self.revalidate,
        };
        tokio::task::spawn_blocking(move || op(&mut replica.store()?))
            .await
            .map_err(std::io::Error::other)?
    }

    async fn start(&mut self, mode: Mode) -> Result<Cursor> {
        self.local(move |store| {
            let db = store.owned.db.begin_read()?;
            let base = store.base(&db)?;
            let mut frontier = base.frontier;
            let saved = if mode == Mode::Recover {
                let (_, _, bytes) = store.failure()?.ok_or(Error::Configuration)?;
                store.reset_private()?;
                Some(bytes.into())
            } else {
                if store.failure()?.is_some() {
                    return Err(Error::ReplayHalted);
                }
                match recover_progress(&db, &store.pins, &base.body)? {
                    Some(progress) => {
                        frontier = progress.state.frontier;
                        Some(progress.target.into())
                    }
                    None => None,
                }
            };
            Ok(Cursor {
                base: base.body,
                frontier,
                saved,
            })
        })
        .await
    }

    /// Serve the last snapshot even during a stall or durable halt.
    pub async fn run(mut self, upstream: Endpoint, tls: Option<TlsConnector>, interval: Duration) {
        let session = upstream.session(tls.as_ref());
        loop {
            if let Err(e) = self.sync(&session, Mode::Poll).await {
                eprintln!("directory replication stopped: {e}");
                std::future::pending::<()>().await;
            }
            sleep(interval.max(Duration::from_millis(1))).await;
        }
    }

    /// Operator-only recovery starts over at the last serving checkpoint.
    /// A single failed replay leaves the original evidence in place.
    pub async fn recover(
        mut self,
        upstream: Endpoint,
        tls: Option<TlsConnector>,
    ) -> https::Result<()> {
        self.sync(&upstream.session(tls.as_ref()), Mode::Recover)
            .await
    }

    async fn sync(&mut self, session: &Session<'_>, mode: Mode) -> https::Result<()> {
        let Cursor {
            base,
            mut frontier,
            saved,
        } = self.start(mode).await?;
        let mut delay = Duration::from_secs(1);
        let pins = self.config.pins()?;
        let mut fixed = saved;
        let (certificate, target) = loop {
            let bytes = match fixed.take() {
                Some(cert) => cert,
                None => match fetch::checkpoint(session, pins.max_certificate_len()).await {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        backoff(e, &mut delay).await;
                        continue;
                    }
                },
            };
            match pins.verify(&bytes).and_then(|cert| {
                cert.body().check_successor(&base)?;
                Ok(cert.body().clone())
            }) {
                Ok(body) => break (bytes, body),
                Err(e) if mode == Mode::Recover || frontier.size() != base.tree_size() => {
                    return Err(e.into());
                }
                Err(e) => backoff(e.into(), &mut delay).await,
            }
        };
        let mut cached = Vec::new();
        delay = Duration::from_secs(1);
        loop {
            let start = frontier.size();
            let batch = if start == target.tree_size() {
                fetch::Batch {
                    raw: vec![],
                    remaining: vec![],
                }
            } else {
                match fetch::events(session, &frontier, &target, &cached, self.revalidate).await {
                    Ok(batch) => {
                        // Operator recovery can repeat any earlier interval.
                        self.revalidate = mode == Mode::Recover;
                        batch
                    }
                    Err(e) if mode == Mode::Recover => return Err(e),
                    Err(e) => {
                        self.revalidate = true;
                        backoff(e, &mut delay).await;
                        continue;
                    }
                }
            };
            let cert = certificate.clone();
            let position = self
                .local(move |store| {
                    let raw = batch
                        .raw
                        .iter()
                        .map(|bytes| bytes.as_ref())
                        .collect::<Vec<_>>();
                    let input = Batch {
                        certificate: &cert,
                        start,
                        raw: &raw,
                        remaining: &batch.remaining,
                    };
                    let time = now()?;
                    if let Some(frontier) = store.apply(input, time, mode)? {
                        Ok(Some((frontier, batch.remaining)))
                    } else {
                        store.prune(time)?;
                        Ok(None)
                    }
                })
                .await?;
            let Some((next, remaining)) = position else {
                return Ok(());
            };
            frontier = next;
            cached = remaining;
            delay = Duration::from_secs(1);
        }
    }
}

async fn backoff(error: Box<dyn std::error::Error + Send + Sync>, delay: &mut Duration) {
    eprintln!("log replication attempt failed: {error}");
    sleep(*delay).await;
    *delay = (*delay * 2).min(Duration::from_secs(60));
}
