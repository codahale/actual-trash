//! Disposable HTTP/2 directory backed by the independent local client vectors.
use crate::vector::Vector;
use actual_trash_keys::{Event, Identity, certificate::Body, directory::Leaf};
use http_body_util::Full;
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    server::conn::http2,
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{net::TcpListener, task::JoinSet};

const LOCAL: Vector = Vector(include_str!("../vectors/client-local.txt"));
const EVENTS: Vector = Vector(include_str!("../vectors/key-events.txt"));

pub struct Directory {
    pub url: String,
    size: Arc<AtomicUsize>,
    _tasks: JoinSet<()>,
}

static ROUTES: LazyLock<BTreeMap<String, Bytes>> = LazyLock::new(|| {
    let mut routes = BTreeMap::new();
    let id = Identity::from(LOCAL.bytes("owner"));
    let mut leaf = Leaf::empty(id);
    let start = Identity::from(leaf.head);
    for (index, name) in ["initial", "rotate", "retire_after_rotate", "revoke"]
        .iter()
        .enumerate()
    {
        let size = index + 1;
        let cert = LOCAL.bytes_vec(&format!("checkpoint_{size}"));
        let body = Body::parse(&cert[..Body::PREFIX]).unwrap();
        let digest = Identity::from(body.directory_root().digest);
        let raw = EVENTS.bytes_vec(name);
        let old = Identity::from(leaf.head);
        leaf.apply(index as u64, &Event::parse(&raw).unwrap().verify().unwrap())
            .unwrap();
        let head = Identity::from(leaf.head);
        let mut route = |url, key: String| {
            routes.insert(url, Bytes::from(LOCAL.bytes_vec(&key)));
        };
        route(format!("/proof/{digest}/-"), format!("group_{size}"));
        route(format!("/bucket/-/{digest}/1"), format!("bucket_{size}"));
        route(
            format!("/extension/{index}/{size}"),
            format!("extension_{size}"),
        );
        route(format!("/audit/{id}/{old}/{head}"), format!("audit_{size}"));
        if index > 0 {
            route(
                format!("/extension/0/{size}"),
                format!("extension_0_{size}"),
            );
            route(
                format!("/audit/{id}/{start}/{head}"),
                format!("audit_0_{size}"),
            );
        }
        routes.insert(format!("/checkpoint/{size}"), cert.into());
    }
    routes
});

impl Directory {
    pub async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let size = Arc::new(AtomicUsize::new(1));
        let target = size.clone();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let size = target.clone();
                clients.spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let n = size.load(Ordering::Relaxed);
                        async move {
                            assert_eq!(req.method(), "GET");
                            let path = match req.uri().path() {
                                "/checkpoint" => format!("/checkpoint/{n}"),
                                path => path.to_owned(),
                            };
                            let data = ROUTES
                                .get(&path)
                                .unwrap_or_else(|| panic!("unexpected directory read {path}"));
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .header("content-type", "application/octet-stream")
                                    .body(Full::new(data.clone()))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
            }
        });
        Self {
            url,
            size,
            _tasks: tasks,
        }
    }

    pub fn set_size(&self, size: usize) {
        assert!((1..=4).contains(&size));
        self.size.store(size, Ordering::Relaxed);
    }
}
