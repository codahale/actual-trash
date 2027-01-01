//! Serve only local, fully replayed snapshots (§7.5). A read has no handle
//! to the upstream origin, replication schedule or writer.

use crate::{
    Error, Result,
    storage::{Reader, Snapshot},
};
use actual_trash_https::BINARY;
use actual_trash_keys::{
    Identity,
    directory::{Bucket, Leaf, MAX_PREFIX_BITS, Prefix, Value, verify_group},
    tlog::Hash,
};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{
        HeaderValue, StatusCode,
        header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE},
    },
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use hyper::body::Frame;
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::sync::{Semaphore, mpsc};

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const MISSING: StatusCode = StatusCode::NOT_FOUND;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

const CHECKPOINT: &str = "max-age=5, must-revalidate, no-transform";
const IMMUTABLE: &str = "public, max-age=31536000, immutable, no-transform";
const PRIVATE: &str = "private, no-store";

#[derive(Clone)]
struct Access {
    reader: Reader,
    slots: Arc<Semaphore>,
}

pub fn router(reader: Reader) -> Router {
    Router::new()
        .route("/{*path}", get(read))
        .layer(middleware::map_response(
            |mut response: Response| async move {
                response
                    .headers_mut()
                    .entry(CACHE_CONTROL)
                    .or_insert(HeaderValue::from_static("no-store"));
                response
            },
        ))
        .with_state(Access {
            reader,
            slots: Arc::new(Semaphore::new(16)),
        })
}

// Release the other retained versions before waiting on the consumer.
enum Selected {
    BadDepth,
    Proof(Prefix),
    Bucket(Bucket, u64),
}

enum Query {
    Checkpoint,
    Extension(u64, u64),
    Proof(Hash, Prefix),
    Bucket(Prefix, Hash, u64),
    Audit(u64, u64),
}

type Http<T> = std::result::Result<T, StatusCode>;

fn number(s: &str) -> Http<u64> {
    if s.len() > 1 && s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD);
    }
    s.parse().map_err(|_| BAD)
}

fn digest(s: &str) -> Http<Hash> {
    Ok(*s.parse::<Identity>().map_err(|_| BAD)?.as_bytes())
}

fn prefix(s: &str, max: u16) -> Http<Prefix> {
    let bits = if s == "-" { "" } else { s };
    if s.is_empty() || bits.len() > usize::from(max) {
        return Err(BAD);
    }
    let mut id = [0; Identity::SIZE];
    for (i, digit) in bits.bytes().enumerate() {
        match digit {
            b'0' => (),
            b'1' => id[i / 8] |= 0x80 >> (i % 8),
            _ => return Err(BAD),
        }
    }
    Prefix::new(id.into(), bits.len() as u16).map_err(|_| BAD)
}

impl Query {
    // Parse raw path components before any URL decoding.
    fn parse(path: &str) -> Http<Self> {
        let mut fields = path.strip_prefix('/').ok_or(BAD)?.split('/');
        let mut next = || fields.next().ok_or(BAD);
        let query = match next()? {
            "checkpoint" => Self::Checkpoint,
            route @ ("extension" | "audit") => {
                let (old, new) = (number(next()?)?, number(next()?)?);
                if old >= new {
                    return Err(BAD);
                }
                if route == "audit" {
                    Self::Audit(old, new)
                } else {
                    Self::Extension(old, new)
                }
            }
            "proof" => Self::Proof(digest(next()?)?, prefix(next()?, MAX_PREFIX_BITS - 5)?),
            "bucket" => {
                let (prefix, root, offset) = (
                    prefix(next()?, MAX_PREFIX_BITS)?,
                    digest(next()?)?,
                    number(next()?)?,
                );
                if offset != 0 && !offset.is_power_of_two() {
                    return Err(BAD);
                }
                Self::Bucket(prefix, root, offset)
            }
            _ => return Err(MISSING),
        };
        if fields.next().is_some() {
            return Err(BAD);
        }
        Ok(query)
    }

    fn cache(&self) -> &'static str {
        match self {
            Self::Checkpoint => CHECKPOINT,
            Self::Audit(..) => PRIVATE,
            _ => IMMUTABLE,
        }
    }

    fn serve(self, reader: &Reader, out: &Output) -> Result<StatusCode> {
        let Some(current) = reader.current()? else {
            return Ok(MISSING);
        };
        match self {
            Self::Checkpoint => out.send(current.certificate().to_vec())?,
            Self::Extension(old, new) => {
                if new > current.body().tree_size() {
                    return Ok(MISSING);
                }
                out.send(current.roots(old, new)?.as_flattened().to_vec())?;
            }
            Self::Audit(old, new) => {
                if !current.history(old, new, |index, raw| {
                    let mut record = Vec::with_capacity(8 + raw.len());
                    record.extend(index.to_be_bytes());
                    record.extend_from_slice(raw);
                    out.send(record)
                })? {
                    return Ok(MISSING);
                }
            }
            Self::Proof(..) | Self::Bucket(..) => {
                let Some((snapshot, selected)) = self.select(reader, current, out)? else {
                    return Ok(MISSING);
                };
                match selected {
                    Selected::BadDepth => return Ok(BAD),
                    Selected::Proof(group) => out.send(snapshot.group_proof(group)?)?,
                    Selected::Bucket(bucket, offset) => {
                        if offset < snapshot.body().population().count() {
                            let mut state = bucket.openings();
                            for rank in 1..=last_rank(offset) {
                                if out.0.is_closed() {
                                    break;
                                }
                                let Some((leaf, proof)) = snapshot.next_opening(&mut state)? else {
                                    break;
                                };
                                if rank > offset {
                                    out.send(record(&snapshot, leaf, &proof)?)?;
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(StatusCode::OK)
    }

    fn select(
        &self,
        reader: &Reader,
        current: Snapshot,
        out: &Output,
    ) -> Result<Option<(Snapshot, Selected)>> {
        if let Some(selected) = self.version(&current)? {
            return Ok(Some((current, selected)));
        }
        let before = current.body().tree_size();
        drop(current);
        for item in reader.retained()? {
            if out.0.is_closed() {
                break;
            }
            let item = item?;
            if item.body().tree_size() < before
                && let Some(selected) = self.version(&item)?
            {
                return Ok(Some((item, selected)));
            }
        }
        Ok(None)
    }

    // A bucket can remain available after the rest of its map has changed.
    // Match the requested prefix and digest against each retained snapshot.
    fn version(&self, snapshot: &Snapshot) -> Result<Option<Selected>> {
        let body = snapshot.body();
        let depth = body.population().depth();
        let group_depth = depth.saturating_sub(5);
        match *self {
            Self::Proof(digest, group) if body.directory_root().digest == digest => {
                if group.depth() != group_depth {
                    return Ok(Some(Selected::BadDepth));
                }
                Ok(Some(Selected::Proof(group)))
            }
            Self::Bucket(prefix, root, offset) if prefix.depth() == depth => {
                let bucket = if let Some(bucket) = Bucket::from_root(body) {
                    bucket
                } else {
                    let group = Prefix::new(prefix.key(), group_depth)?;
                    verify_group(
                        body.tree_size(),
                        body.directory_root(),
                        body.population(),
                        group,
                        &snapshot.group_proof(group)?,
                    )?
                    .into_iter()
                    .find(|b| b.prefix() == prefix)
                    .ok_or(Error::Corrupt)?
                };
                Ok((bucket.summary().digest == root).then_some(Selected::Bucket(bucket, offset)))
            }
            _ => Ok(None),
        }
    }
}

// Rank 2^64 cannot exist, even in the last batch of a full log.
fn last_rank(offset: u64) -> u64 {
    offset.saturating_add(offset.max(1))
}

fn record(snapshot: &Snapshot, leaf: Leaf, proof: &[u8]) -> Result<Vec<u8>> {
    // The last modification can be an ineffective publication. Only the
    // effective index identifies the event that belongs in this record.
    let mut raw = match leaf.value {
        Value::Absent => {
            let mut raw = vec![0];
            raw.extend(leaf.id.as_bytes());
            raw
        }
        Value::Active { index, .. } | Value::Revoked { index, .. } => {
            let mut raw = snapshot.event(index)?;
            raw.extend(index.to_be_bytes());
            if let Value::Revoked { count, .. } = leaf.value {
                raw.extend(count.to_be_bytes());
            }
            raw
        }
    };
    raw.extend(leaf.head);
    raw.extend_from_slice(proof);
    Ok(raw)
}

// Keep at most two queued records per worker. Cancellation releases the
// version pin and permit even when the writer was blocked on a send.
enum Part {
    Data(Bytes),
    End(StatusCode),
}

struct Output(mpsc::Sender<Part>);

impl Output {
    fn send(&self, bytes: Vec<u8>) -> Result<()> {
        self.0
            .blocking_send(Part::Data(bytes.into()))
            .map_err(|_| Error::Io(io::ErrorKind::BrokenPipe.into()))
    }
}

struct Stream {
    first: Option<Bytes>,
    rest: mpsc::Receiver<Part>,
}

impl hyper::body::Body for Stream {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        if let Some(first) = self.first.take() {
            return Poll::Ready(Some(Ok(Frame::data(first))));
        }
        self.rest.poll_recv(cx).map(|part| match part {
            Some(Part::Data(data)) => Some(Ok(Frame::data(data))),
            Some(Part::End(StatusCode::OK)) => None,
            // A read failure or worker panic must not yield a clean EOF.
            _ => Some(Err(io::ErrorKind::UnexpectedEof.into())),
        })
    }
}

async fn read(State(access): State<Access>, request: Request) -> Http<Response> {
    if request.uri().query().is_some()
        || request
            .headers()
            .get_all(CONTENT_LENGTH)
            .iter()
            .any(|v| v.is_empty() || !v.as_bytes().iter().all(|&b| b == b'0'))
    {
        return Err(BAD);
    }
    let query = Query::parse(request.uri().path())?;
    to_bytes(request.into_body(), 0).await.map_err(|_| BAD)?;
    let cache = query.cache();
    let permit = access.slots.try_acquire_owned().map_err(|_| UNAVAILABLE)?;
    let (tx, mut rest) = mpsc::channel(2);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let out = Output(tx);
        let status = query.serve(&access.reader, &out).unwrap_or(UNAVAILABLE);
        let _ = out.0.blocking_send(Part::End(status));
    });
    let body = match rest.recv().await.ok_or(UNAVAILABLE)? {
        Part::Data(first) => Body::new(Stream {
            first: Some(first),
            rest,
        }),
        Part::End(StatusCode::OK) => Body::empty(),
        Part::End(error) => return Err(error),
    };
    Ok(([(CACHE_CONTROL, cache), (CONTENT_TYPE, BINARY)], body).into_response())
}

#[cfg(test)]
mod tests;
