use super::*;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, ReadBuf, duplex},
    time::{Instant, sleep},
};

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
    let url = endpoint();
    let session = url.session(None);
    *session.idle.lock().unwrap() = Some(Connection::http1(peer).await?);
    let body = session
        .request(request, |r| bounded(r, limit))
        .await??
        .into_body();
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

#[tokio::test(start_paused = true)]
async fn steady_upload_and_download_can_each_outlast_the_stall_timeout() {
    const CHUNK: usize = 128 * 1024;
    const LEN: usize = 40 * CHUNK;
    let (stream, peer) = duplex(16 * 1024);
    let url = endpoint();
    let session = url.session(None);
    *session.idle.lock().unwrap() = Some(Connection::http1(stream).await.unwrap());
    let data = Bytes::from(vec![7; LEN]);
    let request = Request::post("/cosign").body(data.clone()).unwrap();
    let origin = async {
        let mut peer = BufReader::new(peer);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(peer.read_line(&mut headers).await.unwrap(), 0);
        }
        assert!(headers.contains(&format!("content-length: {LEN}\r\n")));
        let mut buf = vec![0; CHUNK];
        for expected in data.chunks(CHUNK) {
            sleep(Duration::from_secs(1)).await;
            peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, expected);
        }
        let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {LEN}\r\n\r\n");
        peer.write_all(reply.as_bytes()).await.unwrap();
        for chunk in data.chunks(CHUNK) {
            sleep(Duration::from_secs(1)).await;
            peer.write_all(chunk).await.unwrap();
        }
    };
    let (reply, ()) = tokio::join!(session.request(request, |r| bounded(r, LEN)), origin);
    assert_eq!(reply.unwrap().unwrap().into_body(), data);
}

#[tokio::test(start_paused = true)]
async fn stalled_upload_and_download_discard_the_connection() {
    for upload in [true, false] {
        let (stream, mut peer) = duplex(1024);
        let url = endpoint();
        let session = url.session(None);
        *session.idle.lock().unwrap() = Some(Connection::http1(stream).await.unwrap());
        let request = if upload {
            Request::post("/cosign")
                .body(Bytes::from(vec![7; 256 * 1024]))
                .unwrap()
        } else {
            Request::default()
        };
        let origin = async {
            if !upload {
                assert_eq!(peer.read_u8().await.unwrap(), b'G');
                peer.write_all(&FIXED[..FIXED.len() - 1]).await.unwrap();
            }
        };
        let start = Instant::now();
        let (reply, ()) = tokio::join!(session.request(request, |r| bounded(r, 3)), origin);
        let error = reply.unwrap_err();
        assert!(error.is::<tokio::time::error::Elapsed>(), "{error}");
        assert_eq!(start.elapsed(), Duration::from_secs(30));
        assert!(session.idle.lock().unwrap().is_none());
    }
}
