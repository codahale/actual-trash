use super::{CONNECTIONS, HANDSHAKE, IDLE, Progress, REQUEST, Result, STREAMS, dispatch};
use actual_trash_https::http3_request_body;
use axum::{
    Router,
    body::{Body, Bytes},
    http::{Request, Response, StatusCode, header::DATE},
    response::IntoResponse,
};
use http_body_util::BodyExt;
use quinn::crypto::rustls::QuicServerConfig;
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::watch, task::JoinSet, time::timeout};
use tokio_rustls::TlsAcceptor;

pub(super) fn bind(addr: SocketAddr, tls: &TlsAcceptor) -> io::Result<quinn::Endpoint> {
    let mut config = tls.config().as_ref().clone();
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.max_early_data_size = 0;
    let crypto = QuicServerConfig::try_from(config).map_err(io::Error::other)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(Some(IDLE.try_into().unwrap()))
        .max_concurrent_bidi_streams(STREAMS.into())
        .max_concurrent_uni_streams(8u32.into())
        .stream_receive_window(65536u32.into())
        .datagram_receive_buffer_size(None);
    config
        .transport_config(Arc::new(transport))
        .migration(false)
        .max_incoming(CONNECTIONS);
    quinn::Endpoint::server(config, addr)
}

pub(super) async fn serve(
    incoming: quinn::Incoming,
    router: Router,
    mut stopping: watch::Receiver<()>,
) {
    let handshake = async {
        let quic = incoming.await?;
        let connection = h3::server::builder()
            .max_field_section_size(32768)
            .build::<_, Bytes>(h3_quinn::Connection::new(quic.clone()))
            .await?;
        Result::Ok((quic, connection))
    };
    let (quic, mut connection) = tokio::select! {
        _ = stopping.changed() => return,
        result = timeout(HANDSHAKE, handshake) => match result {
            Ok(Ok(pair)) => pair,
            _ => return,
        },
    };
    let peer = quic.remote_address();
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            _ = stopping.changed() => break,
            Some(_) = requests.join_next(), if !requests.is_empty() => (),
            // QUIC keepalives alone do not reserve an application slot.
            _ = tokio::time::sleep(IDLE), if requests.is_empty() => return,
            next = connection.accept(), if requests.len() < STREAMS as usize => {
                let Ok(Some(resolver)) = next else { return };
                let router = router.clone();
                requests.spawn(async move {
                    let _ = respond(resolver, peer, router).await;
                });
            }
        }
    }
    let _ = timeout(REQUEST, async {
        let _ = connection.shutdown(0).await;
        while requests.join_next().await.is_some() {}
        // Dropping the h3 driver closes QUIC, including any data still in flight.
        let _ = timeout(Duration::from_secs(1), quic.closed()).await;
    })
    .await;
}

async fn respond(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    peer: SocketAddr,
    router: Router,
) -> Result<()> {
    let (request, stream) = timeout(REQUEST, resolver.resolve_request()).await??;
    let (mut send, recv) = stream.split();
    let (parts, ()) = request.into_parts();
    let response = match http3_request_body(recv, &parts.headers) {
        Ok(body) => dispatch(router, peer, Request::from_parts(parts, Body::new(body))).await,
        Err(_) => (StatusCode::BAD_REQUEST, [("cache-control", "no-store")]).into_response(),
    };
    let (mut parts, body) = response.into_parts();
    // h3 sends headers verbatim. Only format clocks in httpdate's range.
    let now = SystemTime::now();
    if now
        .duration_since(UNIX_EPOCH)
        .is_ok_and(|d| d.as_secs() < 253_402_300_800)
    {
        parts
            .headers
            .entry(DATE)
            .or_insert(httpdate::fmt_http_date(now).parse()?);
    }
    let progress = Progress::new(REQUEST);
    let mut body = progress.track(body);
    progress
        .run(async {
            send.send_response(Response::from_parts(parts, ())).await?;
            while let Some(frame) = body.frame().await {
                if let Ok(data) = frame?.into_data()
                    && !data.is_empty()
                {
                    send.send_data(data).await?;
                }
            }
            send.finish().await?;
            Ok(())
        })
        .await?
}
