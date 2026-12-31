//! Fetch whole representations from the configured log (§§6.4, 7.1–7.2).

use crate::https::Result;
use actual_trash_https::{Session, binary};
use actual_trash_keys::{
    Event,
    certificate::Body,
    tlog::{Frontier, Hash, REPLAY_WIDTH, cover, event_end, leaf_hash},
};
use axum::{
    body::{Body as HttpBody, Bytes, to_bytes},
    http::{
        Request, Response, StatusCode,
        header::{ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE},
    },
};

async fn read(response: Response<HttpBody>, limit: usize) -> Result<Bytes> {
    if response.status() != StatusCode::OK {
        return Err(format!("unexpected log response {}", response.status()).into());
    }
    let headers = response.headers();
    if !binary(headers) || headers.contains_key(CONTENT_RANGE) {
        return Err("expected a whole binary log response".into());
    }
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    let declared = if let Some(value) = lengths.next() {
        if lengths.next().is_some() || !value.as_bytes().iter().all(u8::is_ascii_digit) {
            return Err("invalid log response length".into());
        }
        let len = value.to_str()?.parse::<usize>()?;
        if len > limit {
            return Err("oversized log response".into());
        }
        Some(len)
    } else {
        None
    };
    let bytes = to_bytes(response.into_body(), declared.unwrap_or(limit)).await?;
    if declared.is_some_and(|len| len != bytes.len()) {
        return Err("truncated log response".into());
    }
    Ok(bytes)
}

async fn get(session: &Session<'_>, path: &str, limit: usize, revalidate: bool) -> Result<Bytes> {
    let mut request = Request::get(path).header(ACCEPT_ENCODING, "identity");
    if revalidate {
        request = request.header(CACHE_CONTROL, "no-cache");
    }
    session
        .request(request.body(Bytes::new())?, |response| {
            read(response.map(HttpBody::new), limit)
        })
        .await?
}

pub(super) async fn checkpoint(session: &Session<'_>, limit: usize) -> Result<Bytes> {
    get(session, "/checkpoint", limit, false).await
}

pub(super) struct Batch {
    pub raw: Vec<Bytes>,
    pub remaining: Vec<Hash>,
}

/// Authenticate the candidate bytes against the fixed target before the
/// caller checks standalone event validity or changes any replay state.
pub(super) async fn events(
    session: &Session<'_>,
    frontier: &Frontier,
    target: &Body,
    cached: &[Hash],
    revalidate: bool,
) -> Result<Batch> {
    let start = frontier.size();
    let size = target.tree_size();
    // Cached roots can only shorten a request. Never trust them to advance
    // the replay cursor, even when they reproduce the target.
    let end = if size.saturating_sub(start) > REPLAY_WIDTH
        && start.is_multiple_of(REPLAY_WIDTH)
        && !cached.is_empty()
        && frontier
            .extend(&frontier.root(), size, target.log_root(), cached)
            .is_ok()
    {
        let (_, height) = cover(start, size)?.next().unwrap();
        start + (1u64 << height)
    } else {
        size
    };
    let next = event_end(start, end)?;
    let count = (next - start) as usize;
    let root_bytes = cover(next, end)?.count() * size_of::<Hash>();
    let limit = count * Event::MAX_SIZE + root_bytes;
    let mut bytes = get(
        session,
        &format!("/events/{start}/{end}"),
        limit,
        revalidate,
    )
    .await?;
    let mut candidate = frontier.clone();
    let mut raw = Vec::with_capacity(count);
    for _ in 0..count {
        let (event, _) = Event::decode(&bytes)?.ok_or("incomplete log event")?;
        let event = bytes.split_to(event.as_bytes().len());
        candidate.append(leaf_hash(&event))?;
        raw.push(event);
    }
    if bytes.len() != root_bytes {
        return Err("incorrect log extension length".into());
    }
    let mut remaining = bytes.as_chunks::<64>().0.to_vec();
    if end < size {
        remaining.extend_from_slice(&cached[1..]);
    }
    candidate.extend(&candidate.root(), size, target.log_root(), &remaining)?;
    Ok(Batch { raw, remaining })
}

#[cfg(test)]
mod tests;
