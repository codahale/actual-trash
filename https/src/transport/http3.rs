use super::{Connection, Incoming, Result, TlsConnector, Upload};
use http::{HeaderMap, Method, Request, Response, StatusCode, header::CONTENT_LENGTH, request};
use http_body_util::BodyExt;
use hyper::body::{Body, Buf, Bytes, Frame};
use quinn::crypto::rustls::QuicClientConfig;
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

#[derive(Clone)]
pub(super) struct Sender {
    connection: quinn::Connection,
    requests: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
}

pub(super) async fn connect(
    tls: &TlsConnector,
    host: &str,
    address: SocketAddr,
) -> Result<Connection> {
    let mut config = tls.config().as_ref().clone();
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.enable_early_data = false;
    let crypto = QuicClientConfig::try_from(config)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(8u32.into())
        .datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let endpoint = quinn::Endpoint::client(bind.parse()?)?;
    let connection = endpoint.connect_with(config, address, host)?.await?;
    let (mut driver, requests) = h3::client::builder()
        .max_field_section_size(32768)
        .build(h3_quinn::Connection::new(connection.clone()))
        .await?;
    let sender = Sender {
        connection,
        requests,
    };
    Ok(Connection::start(
        super::Sender::Http3(sender),
        async move {
            driver.wait_idle().await;
        },
    ))
}

impl Sender {
    pub(super) fn ready(&self) -> bool {
        self.connection.close_reason().is_none()
    }

    pub(super) async fn send(
        &mut self,
        parts: request::Parts,
        mut body: Upload,
    ) -> Result<Response<Incoming>> {
        let head = parts.method == Method::HEAD;
        let stream = self
            .requests
            .send_request(Request::from_parts(parts, ()))
            .await?;
        let (mut send, mut recv) = stream.split();
        // A server can reject a request while its upload is flow controlled,
        // or stop reading before the error response reaches us.
        let (response, stop_upload) = {
            let upload = async {
                while let Some(Ok(frame)) = body.frame().await {
                    if let Ok(chunk) = frame.into_data() {
                        send.send_data(chunk).await?;
                    }
                }
                send.finish().await
            };
            let headers = async {
                loop {
                    let response = recv.recv_response().await?;
                    if !response.status().is_informational() {
                        break Result::Ok(response);
                    }
                }
            };
            tokio::pin!(upload, headers);
            let (response, sent) = tokio::select! {
                result = &mut upload => (headers.await?, Some(result)),
                response = &mut headers => (response?, None),
            };
            let status = response.status();
            if status.is_client_error() || status.is_server_error() {
                (response, sent.is_none())
            } else {
                match sent {
                    Some(result) => result?,
                    None => upload.await?,
                }
                (response, false)
            }
        };
        if stop_upload {
            send.stop_stream(h3::error::Code::H3_NO_ERROR);
        }
        let empty = head
            || matches!(
                response.status(),
                StatusCode::NOT_MODIFIED | StatusCode::NO_CONTENT
            );
        let body = receive(Receiver::Client(recv), response.headers(), empty)?;
        Ok(response.map(|()| body))
    }
}

enum Receiver {
    Client(h3::client::RequestStream<h3_quinn::RecvStream, Bytes>),
    Server(h3::server::RequestStream<h3_quinn::RecvStream, Bytes>),
}

struct Http3Body {
    stream: Receiver,
    remaining: Option<u64>,
    trailers: bool,
}

/// Feed QUIC streams through the same bounded body readers as HTTP/1 and HTTP/2.
pub fn http3_request_body(
    stream: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
    headers: &HeaderMap,
) -> Result<Incoming> {
    receive(Receiver::Server(stream), headers, false)
}

fn receive(stream: Receiver, headers: &HeaderMap, empty: bool) -> Result<Incoming> {
    // h3 exposes DATA frames without checking the declared representation length.
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    let remaining = match lengths.next() {
        None => None,
        Some(value) => {
            let length = value.to_str()?;
            if lengths.next().is_some() || !length.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid HTTP/3 content length".into());
            }
            Some(length.parse()?)
        }
    };
    Ok(Http3Body {
        stream,
        remaining: if empty { Some(0) } else { remaining },
        trailers: false,
    }
    .boxed_unsync())
}

impl Body for Http3Body {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>>>> {
        fn bytes(mut data: impl Buf) -> Bytes {
            data.copy_to_bytes(data.remaining())
        }
        if !self.trailers {
            let chunk = match &mut self.stream {
                Receiver::Client(s) => ready!(s.poll_recv_data(cx))?.map(bytes),
                Receiver::Server(s) => ready!(s.poll_recv_data(cx))?.map(bytes),
            };
            if let Some(chunk) = chunk {
                if let Some(left) = &mut self.remaining {
                    *left = left
                        .checked_sub(chunk.len() as u64)
                        .ok_or("oversized HTTP/3 body")?;
                }
                return Poll::Ready(Some(Ok(Frame::data(chunk))));
            }
            if self.remaining.is_some_and(|n| n != 0) {
                return Poll::Ready(Some(Err("truncated HTTP/3 body".into())));
            }
            self.trailers = true;
        }
        let trailers = match &mut self.stream {
            Receiver::Client(s) => ready!(s.poll_recv_trailers(cx))?,
            Receiver::Server(s) => ready!(s.poll_recv_trailers(cx))?,
        };
        Poll::Ready(trailers.map(|headers| Ok(Frame::trailers(headers))))
    }
}
