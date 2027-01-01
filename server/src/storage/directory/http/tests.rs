use super::*;
use crate::storage::{
    Role, Store,
    tests::{certificate, pins, publication, replay, suffix},
};
use actual_trash_keys::{Event, tlog::leaf_hash};
use axum::http::{Method, header::CONTENT_ENCODING};
use tower::ServiceExt;

#[expect(
    dead_code,
    reason = "the HTTP tests need only the shared fixture reader"
)]
#[path = "../../../../../test-support/vector.rs"]
mod vector;

const EVENTS: vector::Vector =
    vector::Vector(include_str!("../../../../../vectors/key-events.txt"));

fn setup() -> Result<(tempfile::TempDir, Store<'static>, Router)> {
    let dir = tempfile::tempdir()?;
    let store = Store::create(&dir.path().join("directory"), Role::Directory, pins())?;
    let api = router(store.reader());
    Ok((dir, store, api))
}

fn hex(hash: Hash) -> Identity {
    Identity::from_bytes(hash)
}

async fn fetch(api: &Router, path: &str, status: u16, cache: &str) -> Bytes {
    let mut data = Bytes::new();
    for method in [Method::GET, Method::HEAD] {
        let req = Request::builder()
            .uri(path)
            .method(method.clone())
            .body(Body::empty())
            .unwrap();
        let res = api.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), status, "{method} {path}");
        assert_eq!(res.headers()[CACHE_CONTROL], cache);
        if status == 200 {
            assert_eq!(res.headers()[CONTENT_TYPE], BINARY);
            assert!(!res.headers().contains_key(CONTENT_ENCODING));
        }
        let bytes = to_bytes(res.into_body(), 4 << 20).await.unwrap();
        if method == Method::GET {
            data = bytes;
        } else {
            assert!(bytes.is_empty());
        }
    }
    data
}

async fn error(api: &Router, path: &str, status: u16) {
    assert!(fetch(api, path, status, "no-store").await.is_empty());
}

#[tokio::test]
async fn empty_reads_accept_decimal_zero_lengths_only() -> Result<()> {
    let (_dir, _, api) = setup()?;
    for method in [Method::GET, Method::HEAD] {
        for (length, status) in [
            ("0", MISSING),
            ("00", MISSING),
            ("", BAD),
            ("+0", BAD),
            ("01", BAD),
        ] {
            let request = Request::builder()
                .method(method.clone())
                .uri("/checkpoint")
                .header(CONTENT_LENGTH, length)
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                api.clone().oneshot(request).await.unwrap().status(),
                status,
                "{method} {length:?}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn reject_noncanonical_paths_and_extra_input() -> Result<()> {
    let (_dir, _, api) = setup()?;
    let digest = "ab".repeat(64);
    for path in [
        "/checkpoint?query".into(),
        "/checkpoint/".into(),
        "/extension/00/1".into(),
        "/extension/+0/1".into(),
        "/extension/%30/1".into(),
        "/extension/1/1".into(),
        "/extension/1/0".into(),
        "/extension/1/2/3".into(),
        "/extension/1/18446744073709551616".into(),
        "/audit/00/1".into(),
        "/audit/+0/1".into(),
        "/audit/0/01".into(),
        "/audit/0/-".into(),
        "/audit/0/1/2".into(),
        "/audit/1/1".into(),
        "/audit/2/1".into(),
        "/audit/0/18446744073709551616".into(),
        format!("/proof/{digest}/"),
        format!("/proof/{digest}/1012"),
        format!("/proof/{digest}/{}", "1".repeat(51)),
        format!("/proof/{digest}/%2d"),
        format!("/proof/{}/-", digest.to_uppercase()),
        format!("/bucket//{digest}/1"),
        format!("/bucket/{}/{digest}/1", "0".repeat(56)),
        format!("/bucket/-/{digest}/00"),
        format!("/bucket/-/{digest}/+1"),
        format!("/bucket/-/{digest}/18446744073709551616"),
        format!("/bucket/-/{digest}/02"),
        format!("/bucket/-/{digest}/3"),
        format!("/bucket/-/{digest}/36893488147419103232"),
    ] {
        error(&api, &path, 400).await;
    }
    for path in [
        "/checkpoint",
        "/events/0/1",
        "/extension/0/18446744073709551615",
        "/submit/event",
    ] {
        error(&api, path, 404).await;
    }
    let req = Request::get("/checkpoint").body(Body::from("bad")).unwrap();
    let res = api.oneshot(req).await.unwrap();
    assert_eq!(res.status(), BAD);
    assert_eq!(res.headers()[CACHE_CONTROL], "no-store");
    Ok(())
}

#[tokio::test]
async fn maximum_extension_in_wire_order() -> Result<()> {
    use crate::storage::{State as Version, sql::key};
    use actual_trash_keys::{certificate::Body as Checkpoint, tlog::Frontier};

    let (_dir, store, api) = setup()?;
    let raw = EVENTS.bytes_vec("revoke");
    let (_, one) = replay(&[&raw]);
    // Distinct roots expose reversals even where the heights are symmetric.
    let roots: [Hash; 126] = std::array::from_fn(|i| [i as u8; 64]);

    // Populate only the rows for [1, 2^63) and [2^63, 2^64 - 1).
    let tx = store.owned.write()?;
    let mut frontier = Frontier::restore(1, &[leaf_hash(&raw)])?;
    for (height, root) in (0..63).chain((0..63).rev()).zip(&roots) {
        frontier.append_subtree(height, *root)?;
        let last = frontier.size() - 1;
        if height == 0 {
            tx.execute(
                "INSERT INTO events VALUES(?,?,?)",
                rusqlite::params![key(last), root, raw],
            )?;
        } else {
            tx.execute(
                "INSERT INTO subtrees VALUES(?,?,?)",
                rusqlite::params![key(last), height, root],
            )?;
        }
    }
    assert_eq!(frontier.size(), u64::MAX);
    let body = Checkpoint::from_parts(
        one.log_id(),
        u64::MAX,
        frontier.root(),
        one.directory_root(),
        one.population().clone(),
    )?;
    let cert = certificate(&body, 1);
    let first = Some(Prefix::new(Event::parse(&raw).unwrap().identity(), 512)?);
    Version {
        body,
        frontier,
        first,
    }
    .install(&tx, &cert, 1)?;
    tx.commit()?;

    let bytes = fetch(&api, "/extension/1/18446744073709551615", 200, IMMUTABLE).await;
    assert_eq!(bytes.len(), 8064);
    assert_eq!(bytes.as_ref(), roots.as_flattened());
    Ok(())
}

#[tokio::test]
async fn private_prefix_cannot_raise_the_serving_limit() -> Result<()> {
    let (_dir, mut store, api) = setup()?;
    let raw = publication(1, None);
    let events = vec![raw.as_slice(); 257];
    let (_, first) = replay(&events[..1]);
    let start = certificate(&first, 1);
    store.replay(&start, 0, &events[..1], &[], 1)?;
    let (_, target) = replay(&events);
    let cert = certificate(&target, 2);
    let pending = format!("/proof/{}/-", hex(target.directory_root().digest));
    error(&api, &pending, 404).await;
    store.replay(&cert, 1, &events[1..256], &suffix(&events, 256), 2)?;
    assert_eq!(fetch(&api, "/checkpoint", 200, CHECKPOINT).await, start);
    error(&api, "/extension/1/256", 404).await;
    error(&api, &pending, 404).await;
    assert_eq!(
        fetch(&api, "/extension/0/1", 200, IMMUTABLE).await.as_ref(),
        leaf_hash(&raw)
    );
    store.replay(&cert, 256, &events[256..], &[], 2)?;
    assert_eq!(fetch(&api, "/checkpoint", 200, CHECKPOINT).await, cert);
    assert_eq!(
        fetch(&api, "/extension/1/256", 200, IMMUTABLE)
            .await
            .as_ref(),
        suffix(&events[..256], 1).as_flattened()
    );
    Ok(())
}

#[test]
fn batches_cover_every_representable_rank() {
    assert_eq!(last_rank(0), 1);
    assert_eq!(last_rank(1), 2);
    assert_eq!(last_rank(2), 4);
    assert_eq!(last_rank(1 << 62), 1 << 63);
    assert_eq!(last_rank(1 << 63), u64::MAX);
}

fn history_record(i: u64, raw: &[u8]) -> Vec<u8> {
    let mut bytes = i.to_be_bytes().to_vec();
    bytes.extend(raw);
    bytes
}

#[tokio::test]
async fn exact_numbered_records_histories_and_retained_versions() -> Result<()> {
    let (_dir, mut store, api) = setup()?;
    let [rotate, initial, revoke, late] =
        ["rotate", "initial", "revoke", "register"].map(|s| EVENTS.bytes_vec(s));
    let public = [11, 12, 13].map(|seed| publication(seed, None));
    let events: &[&[u8]] = &[
        &rotate, &public[0], &public[1], &public[2], &initial, &revoke, &revoke, &late, &public[0],
    ];
    let owner = Event::parse(&rotate).unwrap().identity();
    let group = Prefix::new(owner, 0)?;
    let (old, first) = replay(&events[..4]);
    store.replay(&certificate(&first, 1), 0, &events[..4], &[], 1)?;
    let old_digest = hex(old.root().digest);
    let old_path = format!("/proof/{old_digest}/-");
    let old_bucket = format!("/bucket/-/{old_digest}");
    let proof = old.group_proof(group)?;
    let verified = verify_group(4, old.root(), old.population(), group, &proof)?;
    let mut openings = verified[0].openings();
    let mut ranks = Vec::new();
    for i in (0..4).rev() {
        let (leaf, path) = old.next_opening(&mut openings)?.unwrap();
        let mut expected = if i == 0 {
            assert_eq!(leaf.value, Value::Absent);
            [b"\0".as_slice(), owner.as_bytes()].concat()
        } else {
            [events[i], &(i as u64).to_be_bytes()].concat()
        };
        expected.extend(leaf.head);
        expected.extend(path);
        ranks.push(expected);
    }
    let (new, target) = replay(events);
    let new_digest = hex(new.root().digest);
    let current_path = format!("/proof/{new_digest}/-");
    error(&api, &current_path, 404).await;
    error(&api, "/audit/1/8", 404).await;
    store.replay(&certificate(&target, 5), 4, &events[4..], &[], 5)?;

    assert_eq!(fetch(&api, &old_path, 200, IMMUTABLE).await, proof);
    error(&api, &format!("/proof/{old_digest}/0"), 400).await;
    for (offset, expected) in [
        (0, ranks[0].clone()),
        (1, ranks[1].clone()),
        (2, ranks[2..].concat()),
        (4, vec![]),
        (1u64 << 62, vec![]),
        (1u64 << 63, vec![]),
    ] {
        assert_eq!(
            fetch(&api, &format!("{old_bucket}/{offset}"), 200, IMMUTABLE).await,
            expected
        );
    }

    let proof = fetch(&api, &current_path, 200, IMMUTABLE).await;
    let buckets = verify_group(
        target.tree_size(),
        new.root(),
        new.population(),
        group,
        &proof,
    )?;
    let mut openings = buckets[0].openings();
    // The last two modifications were ineffective publications. The
    // earlier effective events and indices remain in both records.
    for (offset, index) in [(0, 1usize), (1, 5)] {
        let (leaf, path) = new.next_opening(&mut openings)?.unwrap();
        let mut expected = events[index].to_vec();
        expected.extend((index as u64).to_be_bytes());
        if offset == 1 {
            expected.extend(2u64.to_be_bytes());
        }
        expected.extend(leaf.head);
        expected.extend(path);
        let url = format!("/bucket/-/{new_digest}/{offset}");
        assert_eq!(fetch(&api, &url, 200, IMMUTABLE).await, expected);
    }

    assert_eq!(old.leaf(owner)?.modified, 1);
    assert_eq!(new.leaf(owner)?.modified, 8);
    let expected = [0, 4, 5, 7].map(|i| history_record(i as u64, events[i]));
    assert_eq!(expected.each_ref().map(Vec::len), [8868, 8868, 7228, 7300]);
    assert_eq!(
        fetch(&api, "/audit/0/8", 200, PRIVATE).await,
        expected.concat()
    );
    assert_eq!(
        fetch(&api, "/audit/1/8", 200, PRIVATE).await,
        expected[1..].concat()
    );
    error(&api, "/audit/8/1", 400).await;
    // Position 2 belongs to another owner. Position 7 repeats the revocation.
    for path in ["/audit/2/8", "/audit/1/7", "/audit/7/8", "/audit/0/10"] {
        error(&api, path, 404).await;
    }
    store.prune(604)?;
    assert_eq!(
        fetch(&api, &old_path, 200, IMMUTABLE).await,
        old.group_proof(group)?
    );
    let reader = store.reader();
    let mut retained = reader.retained()?;
    assert_eq!(retained.next().unwrap()?.body(), &target);
    store.prune(605)?;
    assert_eq!(retained.next().unwrap()?.body(), &first);
    error(&api, &old_path, 404).await;
    error(&api, &format!("{old_bucket}/0"), 404).await;
    assert_eq!(fetch(&api, "/audit/0/1", 200, PRIVATE).await, expected[0]);
    Ok(())
}

#[tokio::test]
async fn streaming_cancellation_releases_permit_and_failed_worker_truncates() -> Result<()> {
    let (_dir, mut store, _api) = setup()?;
    let raw = publication(0, None);
    let events = [raw.as_slice(); 8];
    let (_, body) = replay(&events);
    store.replay(&certificate(&body, 1), 0, &events, &[], 1)?;
    let access = Access {
        reader: store.reader(),
        slots: Arc::new(Semaphore::new(1)),
    };
    let response = read(
        State(access.clone()),
        Request::get("/audit/0/8").body(Body::empty()).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(access.slots.available_permits(), 0);
    drop(response);
    let permit = tokio::time::timeout(std::time::Duration::from_secs(5), access.slots.acquire())
        .await
        .unwrap()
        .unwrap();
    drop(permit);

    let (sender, rest) = mpsc::channel(1);
    drop(sender);
    let stream = Stream {
        first: Some(Bytes::from_static(b"partial")),
        rest,
    };
    assert!(to_bytes(Body::new(stream), 64).await.is_err());
    Ok(())
}
