use super::*;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncReadExt, ReadBuf, duplex};

// Deliver the response as soon as Hyper writes the request. The peer resets
// the connection on shutdown or if the client needs any more response bytes.
#[derive(Default)]
struct Peer {
    response: &'static [u8],
    trace: Arc<Mutex<Trace>>,
}

#[derive(Default)]
struct Trace {
    request: Vec<u8>,
    shutdown: bool,
}

impl AsyncRead for Peer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.trace.lock().unwrap().request.is_empty() {
            return Poll::Pending;
        }
        if self.response.is_empty() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        Pin::new(&mut self.response).poll_read(cx, buf)
    }
}

impl AsyncWrite for Peer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.trace.lock().unwrap().request.extend_from_slice(buf);
        cx.waker().wake_by_ref();
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.trace.lock().unwrap().shutdown = true;
        Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
    }
}

fn endpoint() -> Endpoint {
    "https://example.org".parse().unwrap()
}

async fn exchange(response: &'static [u8], limit: usize) -> Result<Bytes> {
    let peer = Peer {
        response,
        ..Default::default()
    };
    let trace = peer.trace.clone();
    let request = Request::post("/submit/event")
        .header("connection", "close")
        .body(Bytes::from_static(b"event"))?;
    let mut conn = Connection::http1(peer).await?;
    let response = conn.send(&endpoint(), request).await?;
    let body = bounded(response, limit).await?.into_body();
    let trace = trace.lock().unwrap();
    assert!(trace.shutdown);
    assert_eq!(
        std::str::from_utf8(&trace.request)?
            .matches("POST ")
            .count(),
        1
    );
    Ok(body)
}

const FIXED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
const EMPTY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

#[tokio::test]
async fn shutdown_reset_preserves_complete_responses() {
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    assert_eq!(exchange(FIXED, 3).await.unwrap(), "abc");
    assert_eq!(exchange(chunked, 3).await.unwrap(), "abc");
    assert!(exchange(EMPTY, 0).await.unwrap().is_empty());
}

#[tokio::test]
async fn incomplete_or_oversized_responses_fail() {
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n";
    for wire in [b"".as_slice(), &FIXED[..FIXED.len() - 1], chunked] {
        let error = exchange(wire, 3).await.unwrap_err();
        assert!(!error.downcast_ref::<hyper::Error>().unwrap().is_shutdown());
    }
    assert!(
        exchange(FIXED, 2)
            .await
            .unwrap_err()
            .is::<http_body_util::LengthLimitError>()
    );
}

#[tokio::test]
async fn shutdown_reset_preserves_reader_error() {
    let peer = Peer {
        response: EMPTY,
        ..Default::default()
    };
    let url = endpoint();
    let session = url.session(None);
    let conn = Connection::http1(peer).await.unwrap();
    *session.idle.lock().unwrap() = Some(conn);
    let result = session
        .request(
            Request::builder()
                .header("connection", "close")
                .body(Bytes::new())
                .unwrap(),
            |_| async { Err::<(), _>("rejected") },
        )
        .await
        .unwrap();
    assert_eq!(result, Err("rejected"));
}

#[tokio::test(start_paused = true)]
async fn cancelling_a_request_closes_the_connection() {
    let (stream, mut peer) = duplex(1024);
    let url = endpoint();
    let session = url.session(None);
    let conn = Connection::http1(stream).await.unwrap();
    *session.idle.lock().unwrap() = Some(conn);
    tokio::select! {
        _ = session.request(Request::default(), |r| bounded(r, 3)) => panic!("no response"),
        first = peer.read_u8() => assert_eq!(first.unwrap(), b'G'),
    }
    timeout(Duration::from_secs(1), peer.read_to_end(&mut Vec::new()))
        .await
        .expect("connection still open after cancellation")
        .unwrap();
}
