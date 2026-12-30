//! HTTP validators and single byte ranges for log reads (KEYS.md §7.2).
use super::{BINARY, Body, Bytes, IntoResponse, Method, Parts, Response, StatusCode};
use axum::http::{
    self, HeaderMap, HeaderName,
    header::{
        ACCEPT_RANGES, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, IF_MATCH,
        IF_NONE_MATCH, IF_RANGE, RANGE,
    },
};
use std::{fmt::Write, ops::Range};
use verified_garbage::hashes::sha256::Sha256;

const TILE: &str = "public, max-age=31536000, immutable, no-transform";
const CHECKPOINT: &str = "public, max-age=5, must-revalidate, no-transform";

fn etag(data: &[u8]) -> String {
    let mut tag = String::with_capacity(66);
    tag.push('"');
    for byte in Sha256::digest(data) {
        write!(tag, "{byte:02x}").unwrap();
    }
    tag.push('"');
    tag
}

fn matches(headers: &HeaderMap, name: HeaderName, tag: &str) -> bool {
    let weak = name == IF_NONE_MATCH;
    headers.get_all(name).iter().any(|value| {
        let list = value.as_bytes().trim_ascii();
        // Our quoted hex tags never contain commas. A wildcard must occupy
        // the whole field, since another opaque tag might contain ",*,".
        list == b"*"
            || list.split(|&b| b == b',').any(|item| {
                let item = item.trim_ascii();
                let item = if weak {
                    item.strip_prefix(b"W/").unwrap_or(item)
                } else {
                    item
                };
                item == tag.as_bytes()
            })
    })
}

fn decimal(s: &str) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Any overflowing offset or count exceeds the size of every tile.
    Some(s.parse().unwrap_or(usize::MAX))
}

// Ignore unsupported ranges. An empty range is valid but unsatisfiable.
fn byte_range(headers: &HeaderMap, tag: &str, len: usize) -> Option<Range<usize>> {
    let mut values = headers.get_all(RANGE).iter();
    let (unit, range) = values.next()?.to_str().ok()?.split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") || values.next().is_some() {
        return None;
    }
    // If-Range requires one strong match. We don't issue Last-Modified.
    let mut validators = headers.get_all(IF_RANGE).iter();
    if let Some(value) = validators.next()
        && (value != tag || validators.next().is_some())
    {
        return None;
    }
    let (first, last) = range.split_once('-')?;
    if first.is_empty() {
        return Some(len.saturating_sub(decimal(last)?)..len);
    }
    let start = decimal(first)?;
    if last.is_empty() {
        return Some(start..len);
    }
    let end = decimal(last)?;
    (start <= end).then_some(start..len.min(end.saturating_add(1)))
}

pub(super) fn response(request: &Parts, mut data: Bytes) -> Response {
    let path = request.uri.path();
    let headers = &request.headers;
    // Validate the entire selected representation before considering Range.
    let tag = etag(&data);
    if headers.contains_key(IF_MATCH) && !matches(headers, IF_MATCH, &tag) {
        return StatusCode::PRECONDITION_FAILED.into_response();
    }
    let cache = if path == "/checkpoint" {
        CHECKPOINT
    } else {
        TILE
    };
    let mut reply = http::Response::builder()
        .header(CACHE_CONTROL, cache)
        .header(ETAG, &tag);
    let len = data.len();
    if matches(headers, IF_NONE_MATCH, &tag) {
        // Otherwise Axum infers Content-Length: 0 from the empty body.
        return reply
            .status(StatusCode::NOT_MODIFIED)
            .header(CONTENT_LENGTH, len)
            .body(Body::empty())
            .unwrap();
    }
    if path.starts_with("/tile/entries/") {
        reply = reply.header(ACCEPT_RANGES, "bytes");
        if request.method == Method::GET
            && let Some(range) = byte_range(headers, &tag, len)
        {
            if range.is_empty() {
                return (
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    [
                        (ACCEPT_RANGES, "bytes".to_owned()),
                        (CONTENT_RANGE, format!("bytes */{len}")),
                    ],
                )
                    .into_response();
            }
            let span = format!("bytes {}-{}/{len}", range.start, range.end - 1);
            reply = reply
                .status(StatusCode::PARTIAL_CONTENT)
                .header(CONTENT_RANGE, span);
            data = data.slice(range);
        }
    }
    // Axum sets Content-Length before removing the body for HEAD.
    reply
        .header(CONTENT_TYPE, BINARY)
        .body(Body::from(data))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::Request};

    const DATA: &[u8] = b"0123456789";

    fn read(fields: &[(HeaderName, &str)]) -> Response {
        let mut request = Request::get("/tile/entries/0");
        for (name, value) in fields {
            request = request.header(name, *value);
        }
        let (parts, ()) = request.body(()).unwrap().into_parts();
        response(&parts, Bytes::from_static(DATA))
    }

    #[test]
    fn preconditions_precede_ranges() {
        let tag = etag(DATA);
        let weak = format!("W/{tag}");
        assert_eq!(read(&[(IF_NONE_MATCH, "*")]).status(), 304);
        assert_eq!(read(&[(IF_NONE_MATCH, r#""a,*,b""#)]).status(), 200);
        assert_eq!(
            read(&[(IF_MATCH, &weak), (IF_NONE_MATCH, "*")]).status(),
            412
        );
        assert_eq!(read(&[(IF_MATCH, &tag), (RANGE, "bytes=3-")]).status(), 206);
        assert_eq!(
            read(&[(IF_NONE_MATCH, &tag), (RANGE, "bytes=10-")]).status(),
            304
        );
        for validator in [&weak[..], r#""stale""#, "Sun, 06 Nov 1994 08:49:37 GMT"] {
            let reply = read(&[(RANGE, "bytes=10-"), (IF_RANGE, validator)]);
            assert_eq!(reply.status(), 200);
            assert!(!reply.headers().contains_key(CONTENT_RANGE));
        }
        assert_eq!(
            read(&[(RANGE, "bytes=2-"), (IF_RANGE, &tag), (IF_RANGE, &tag)]).status(),
            200
        );
    }

    #[tokio::test]
    async fn single_byte_ranges() {
        let tag = etag(DATA);
        for (range, span, expected) in [
            ("bytes=2-5", "2-5", "2345"),
            ("bytes=0-0", "0-0", "0"),
            ("Bytes=9-", "9-9", "9"),
            ("bytes=-4", "6-9", "6789"),
            ("bytes=-18446744073709551616", "0-9", "0123456789"),
            ("bytes=8-18446744073709551616", "8-9", "89"),
        ] {
            let reply = read(&[(RANGE, range), (IF_RANGE, &tag)]);
            assert_eq!(reply.status(), 206, "{range}");
            assert_eq!(reply.headers()[ETAG], tag);
            assert_eq!(reply.headers()[CACHE_CONTROL], TILE);
            assert_eq!(reply.headers()[CONTENT_RANGE], format!("bytes {span}/10"));
            assert_eq!(to_bytes(reply.into_body(), 10).await.unwrap(), expected);
        }
        for range in ["bytes=-0", "bytes=10-12", "bytes=18446744073709551616-"] {
            let reply = read(&[(RANGE, range)]);
            assert_eq!(reply.status(), 416);
            assert_eq!(reply.headers()[CONTENT_RANGE], "bytes */10");
        }
        for range in [
            "items=1-",
            "bytes=3-1",
            "bytes=1-2,4-5",
            "bytes=-",
            "bytes=+2-",
        ] {
            assert_eq!(read(&[(RANGE, range)]).status(), 200, "{range}");
        }
        assert_eq!(
            read(&[(RANGE, "bytes=3-"), (RANGE, "bytes=4-")]).status(),
            200
        );
    }
}
