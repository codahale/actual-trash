//! Exercise the thin client's separate contact and owner commits over HTTP.
#![forbid(unsafe_code)]

use actual_trash_client::thin::{
    ClientStore, Deployment, Error, Flags, Network, Publication, Selection, Status, StoredSigner,
};
use actual_trash_client::{Messages, Mode};
use actual_trash_keys::{Identity, directory::Value, leaf_hash};
use actual_trash_server::{
    https::Listener,
    storage::{Reader, directory, log},
    validating,
};
use axum::{Router, extract::Request, middleware};
use std::{
    future::pending,
    io::{Cursor, Read},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use tokio::{
    task::JoinSet,
    time::{sleep, timeout},
};
use verified_garbage::mldsa87::SigningKey87;

const INTERVAL: Duration = Duration::from_millis(20);

fn clock() -> Option<u64> {
    Some(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
}

async fn listen(tasks: &mut JoinSet<()>, app: Router) -> String {
    let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tasks.spawn(async move { listener.serve(app, pending()).await.unwrap() });
    url
}

async fn replicated(reader: &Reader, size: u64) {
    timeout(Duration::from_secs(15), async {
        loop {
            if let Some(snapshot) = reader.current().unwrap()
                && snapshot.body().tree_size() >= size
            {
                assert_eq!(snapshot.body().tree_size(), size);
                return;
            }
            sleep(INTERVAL).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("directory failed to reach {size}"));
}

fn log_fixture(root: &Path) -> (SigningKey87, SigningKey87, log::Config) {
    let key = SigningKey87::from_seed(&[1; 32]).unwrap();
    let cosigner = SigningKey87::from_seed(&[2; 32]).unwrap();
    let config = log::Config {
        log: key.verifying_key().clone(),
        witnesses: vec![cosigner.verifying_key().clone()],
        threshold: 1,
        faults: 0,
        db: root.join("log"),
        independent: root.join("log.record"),
    };
    config.initialize().unwrap();
    (key, cosigner, config)
}

#[tokio::test]
async fn submission_redirects_leave_one_retryable_event() -> actual_trash_client::thin::Result<()> {
    use actual_trash_https::SubmissionToken;
    use axum::{body::to_bytes, http::StatusCode, response::IntoResponse, routing::post};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;

    let dir = tempfile::tempdir()?;
    let (_, _, config) = log_fixture(dir.path());
    let token = || SubmissionToken::read(&[b'a'; 64][..]).unwrap();
    let mut tasks = JoinSet::new();
    // Any request to either destination is a failure, even without the bearer token.
    let redirected = Arc::new(AtomicUsize::new(0));
    let hits = redirected.clone();
    let trap = Router::new().fallback(move || async move {
        hits.fetch_add(1, Ordering::Relaxed);
    });
    let other = listen(&mut tasks, trap.clone()).await;
    let cross = format!("{other}/elsewhere");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let trace = requests.clone();
    let db = config.clone();
    // Try each origin and status before and after admission. A final lost
    // acknowledgement precedes the change to the owner's retry eligibility.
    const BEFORE: usize = 4;
    const REPLIES: [(u16, bool); 9] = [
        (307, false),
        (308, false),
        (307, true),
        (308, true),
        (307, false),
        (308, false),
        (307, true),
        (200, false),
        (308, true),
    ];
    let proxy = move |req: Request| async move {
        assert!(token().accepts(req.headers()));
        let (parts, body) = req.into_parts();
        let raw = to_bytes(body, actual_trash_keys::Event::MAX_SIZE)
            .await
            .unwrap();
        let attempt = {
            let mut requests = trace.lock().unwrap();
            requests.push(raw.clone());
            requests.len() - 1
        };
        let (code, cross_origin) = REPLIES[attempt];
        let status = StatusCode::from_u16(code).unwrap();
        if attempt >= BEFORE {
            let log = Arc::new(log::Log::open(db).unwrap());
            let response = log::router(log, Some(token()), log::Limits::default())
                .oneshot(Request::from_parts(parts, axum::body::Body::from(raw)))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()["cache-control"], "no-store");
            if status == StatusCode::OK {
                return response;
            }
        }
        let location = if cross_origin { &cross } else { "/elsewhere" };
        (
            status,
            [("location", location), ("cache-control", "no-store")],
        )
            .into_response()
    };
    let app = Router::new()
        .route("/submit/event", post(proxy))
        .fallback_service(trap);
    let url = listen(&mut tasks, app).await;
    let deployment = Deployment {
        log: (&config.log, &url),
        witnesses: config.witnesses.iter().collect(),
        threshold: config.threshold,
        faults: config.faults,
        directories: vec![&other],
    };
    let network = Network::new(&deployment, &[])?.with_submission_token(token());
    let path = dir.path().join("client");
    let mut client = ClientStore::create(&path, deployment.clone())?;
    let id = client.generate_identity()?;
    client.pin_contact("self", id)?;
    let raw = client.prepare_publish(client.signer(id)?.software()?, Publication::Rotate)?;
    let hash = leaf_hash(&raw);
    let initial = client.publication(id, hash)?;
    for (i, (code, _)) in REPLIES.into_iter().enumerate() {
        let result = client.submit_publish(&network, id, hash).await;
        if code == 200 {
            result?;
        } else {
            assert!(matches!(result, Err(Error::Http(status)) if status == code));
        }
        assert_eq!(redirected.load(Ordering::Relaxed), 0);
        {
            let requests = requests.lock().unwrap();
            assert_eq!(requests.len(), i + 1);
            assert_eq!(requests[i], raw);
        }
        assert_eq!(config.audit(None).unwrap().admitted, u64::from(i >= BEFORE));
        client = ClientStore::open(&path, deployment.clone())?;
        assert_eq!(client.retry_hashes(id)?, [hash]);
        assert_eq!(client.retry(id, hash)?, raw);
        assert_eq!(client.publication(id, hash)?, initial);
        assert!(client.checkpoint().is_none());
        assert_eq!(client.owners()[&id].publications.len(), 1);
        assert_eq!(client.owners()[&id].receiver_keys().count(), 1);
        assert_eq!(client.owners()[&id].audit, Default::default());
        assert_eq!(client.contact(id).unwrap(), &Default::default());
    }
    let mut changed = ClientStore::open(&path, deployment)?;
    changed.begin_recovery(id)?;
    assert!(matches!(
        client.submit_publish(&network, id, hash).await,
        Err(Error::Stale)
    ));
    assert!(matches!(
        changed.submit_publish(&network, id, hash).await,
        Err(Error::Restricted)
    ));
    assert_eq!(requests.lock().unwrap().len(), REPLIES.len());
    tasks.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn contacts_restrict_an_owner_until_the_history_is_audited() {
    let dir = tempfile::tempdir().unwrap();
    timeout(Duration::from_secs(45), exercise(dir.path()))
        .await
        .expect("thin client refresh")
        .unwrap();
}

async fn exercise(root: &Path) -> actual_trash_client::thin::Result<()> {
    let mut tasks = JoinSet::new();
    let (key, cosigner, log_config) = log_fixture(root);
    let public = key.verifying_key().clone();
    let witness = cosigner.verifying_key().clone();
    let config = validating::Config {
        log: public.clone(),
        witnesses: vec![witness.clone()],
        threshold: 1,
        faults: 0,
        primary: root.join("witness"),
        independent: root.join("witness.record"),
    };
    config.initialize(&witness).unwrap();
    let service = validating::Service::open(cosigner, vec![config]).unwrap();
    let witness_url = listen(&mut tasks, service.router()).await;

    let server = Arc::new(log::Log::open(log_config).unwrap());
    let peers = [(Identity::from(&witness), witness_url.parse().unwrap())].into();
    let publisher = log::Publisher::new(server.clone(), key, peers, None).unwrap();
    let log_url = listen(
        &mut tasks,
        log::router(server, None, log::Limits::default()),
    )
    .await;
    tasks.spawn(publisher.run(INTERVAL));

    let config = directory::Config {
        log: public.clone(),
        witnesses: vec![witness.clone()],
        threshold: 1,
        faults: 0,
        db: root.join("directory"),
    };
    config.initialize().unwrap();
    let replica = directory::Replica::open(config).unwrap();
    let reader = replica.reader();
    let paths = Arc::new(Mutex::new(Vec::new()));
    let trace = paths.clone();
    let app =
        directory::router(reader.clone()).layer(middleware::map_request(move |req: Request| {
            trace.lock().unwrap().push(req.uri().path().to_string());
            async move { req }
        }));
    let url = listen(&mut tasks, app).await;
    tasks.spawn(replica.run(log_url.parse().unwrap(), None, INTERVAL));
    replicated(&reader, 0).await;

    let deployment = Deployment {
        log: (&public, &log_url),
        witnesses: vec![&witness],
        threshold: 1,
        faults: 0,
        directories: vec![&url],
    };
    let network = Network::new(&deployment, &[])?;
    let path = root.join("client");
    let mut client = ClientStore::create(&path, deployment.clone())?;
    let id = client.generate_identity()?;
    let StoredSigner::Software(owner) = client.signer(id)? else {
        panic!()
    };
    client.pin_contact("self", id)?;
    let absent = Identity::from([7; 64]);
    client.pin_contact("absent", absent)?;
    let report = client
        .refresh(&network, 0, Selection::All, clock, |_| {})
        .await?;
    assert_eq!(report.size, 0);
    assert_eq!(report.audits[0].status, Status::Verified);
    paths.lock().unwrap().clear();

    let raw = client.prepare_publish(&*owner, Publication::SigningOnly)?;
    let hash = leaf_hash(&raw);
    client.submit_publish(&network, id, hash).await?;
    client.submit_publish(&network, id, hash).await?;
    assert!(!client.publication(id, hash)?.flags.included);
    replicated(&reader, 1).await;

    let report = client
        .refresh(&network, 0, Selection::Contacts, clock, |_| {})
        .await?;
    assert_eq!(report.size, 1);
    assert!(report.audits.is_empty());
    assert_eq!(report.contacts[&id], Status::Verified);
    let record = client.contact(absent).unwrap();
    assert_eq!(record.size, Some(1));
    assert_eq!(record.entry.as_ref().unwrap().leaf.value, Value::Absent);
    {
        let requests = std::mem::take(&mut *paths.lock().unwrap());
        assert_eq!(&requests[..2], ["/checkpoint", "/extension/0/1"]);
        assert!(requests.iter().all(|path| !path.starts_with("/proof/")));
        assert!(requests.iter().any(|path| path.starts_with("/bucket/")));
        assert!(requests.iter().all(|path| !path.starts_with("/audit/")));
    }
    assert_eq!(client.owners()[&id].pending, 1);
    assert_eq!(client.owners()[&id].audit.size, Some(0));
    drop(client);

    let mut client = ClientStore::open(&path, deployment.clone())?;
    assert!(matches!(client.retry(id, hash), Err(Error::Restricted)));
    let files = Messages::new(&client, Mode::Interactive, clock, 300);
    assert!(files.sign(&*owner, &b""[..]).is_err());
    assert!(matches!(
        client.prepare_publish(&*owner, Publication::Rotate),
        Err(Error::Restricted)
    ));
    let report = client
        .refresh(&network, 0, Selection::Owner(id), clock, |_| {})
        .await?;
    assert!(report.audits[0].unknown.is_empty());
    assert_eq!(report.audits[0].status, Status::Verified);
    assert_eq!(client.owners()[&id].pending, 0);
    assert!(client.publication(id, hash)?.confirmed);
    assert!(
        paths
            .lock()
            .unwrap()
            .iter()
            .any(|path| path == "/audit/0/1")
    );
    drop(client);

    // Both rotations reference the same predecessor. Admission order chooses the effective one.
    let mut client = ClientStore::open(&path, deployment.clone())?;
    assert!(client.publication(id, hash)?.confirmed);
    let first = leaf_hash(&client.prepare_publish(&*owner, Publication::Rotate)?);
    let second = leaf_hash(&client.prepare_publish(&*owner, Publication::Rotate)?);
    client.submit_publish(&network, id, second).await?;
    client.submit_publish(&network, id, first).await?;
    replicated(&reader, 3).await;
    let report = client
        .refresh(&network, 0, Selection::All, clock, |_| {})
        .await?;
    assert!(!report.audits[0].missing_receiver);
    assert!(report.audits[0].unknown.is_empty());
    let winner = client.publication(id, second)?;
    assert!(winner.confirmed && winner.flags.effective && winner.flags.included);
    let other = client.publication(id, first)?;
    assert_eq!(
        other.flags,
        Flags {
            authorized: true,
            included: true,
            effective: false
        }
    );
    assert!(!other.current && !other.confirmed);
    assert!(client.retry_hashes(id)?.is_empty());

    // The self nickname must use the audited binding even if the contact
    // record is usable. A later revocation changes only new operations.
    let frozen = ClientStore::open(&path, deployment.clone())?;
    let files = Messages::new(&frozen, Mode::Interactive, clock, 300);
    let mut ciphertext = Vec::new();
    let _ = files
        .encrypt(
            &*owner,
            &[frozen.contacts()["self"], id],
            &b"letters"[..],
            &mut ciphertext,
        )
        .unwrap();
    let mut opened = files
        .decrypt_reader(None, Cursor::new(&ciphertext))
        .unwrap()
        .value;
    assert!(
        files
            .authenticate(Some(&[]), ciphertext.as_slice())
            .is_err()
    );

    // Submission by another device must reach this owner through a contact-only refresh.
    let cert = client.revoke_certificate(&*owner)?;
    let mut device = ClientStore::create(root.join("other"), deployment.clone())?;
    device.import_certificate(&cert)?;
    device
        .submit_revocation(&network, id, leaf_hash(cert.as_bytes()))
        .await?;
    replicated(&reader, 4).await;
    assert!(client.revocation(id).is_none());
    client
        .refresh(&network, 0, Selection::Contact(id), clock, |_| {})
        .await?;
    drop(client);
    let client = ClientStore::open(&path, deployment)?;
    assert_eq!(client.revocation(id), Some(cert.as_bytes()));
    assert_eq!(client.owners()[&id].pending, 4);
    assert_eq!(client.owners()[&id].audit.size, Some(3));
    assert!(!client.publication(id, second)?.confirmed);
    let mut plaintext = Vec::new();
    opened.read_to_end(&mut plaintext)?;
    assert_eq!(plaintext, b"letters");
    assert!(matches!(
        files.authenticate(None, ciphertext.as_slice()),
        Err(actual_trash_client::Error::Policy(Error::Stale))
    ));
    let files = Messages::new(&client, Mode::Interactive, clock, 300);
    assert!(
        matches!(files.authenticate(None,ciphertext.as_slice()), Err(actual_trash_client::Error::Revoked(revoked)) if revoked==id)
    );
    tasks.shutdown().await;
    Ok(())
}
