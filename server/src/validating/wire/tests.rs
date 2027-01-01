use super::*;
use actual_trash_keys::{
    VerifyingKey87,
    directory::{Population, Summary},
};
use hyper::body::Frame;
use std::{
    collections::VecDeque,
    pin::Pin,
    sync::LazyLock,
    task::{Context, Poll},
};
use verified_garbage::mldsa87::SigningKey87;

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[24; 32]).unwrap());
static WITNESSES: LazyLock<[VerifyingKey87; 4]> = LazyLock::new(|| {
    std::array::from_fn(|i| VerifyingKey87::from_bytes(&[i as u8; VerifyingKey87::SIZE]))
});

fn pins() -> Pins<'static> {
    Pins::new(LOG.verifying_key(), &*WITNESSES, 3, 1).unwrap()
}

fn body(size: u64, count: u64) -> Body {
    if size == 0 {
        return Body::genesis(LOG.verifying_key());
    }
    Body::from_parts(
        Identity::from(LOG.verifying_key()),
        size,
        [8; 64],
        Summary {
            modified: size,
            pair: [count.saturating_sub(1), count.saturating_sub(2)],
            digest: [9; 64],
        },
        Population::new(count, size).unwrap(),
    )
    .unwrap()
}

fn header(base: u64, target: &Body, flag: u8) -> Vec<u8> {
    let mut data = base.to_be_bytes().to_vec();
    let bytes = target.encode();
    data.extend_from_slice(&bytes);
    data.extend_from_slice(&LOG.sign(&bytes, Body::LOG_CONTEXT).unwrap());
    data.push(flag);
    data
}

// These fixtures are intentionally invalid cryptographically. Only the
// verifier for a required certificate should inspect those fields.
fn proof(base: &Body, old: u64, bitmap: u8) -> Vec<u8> {
    let mut data = old.to_be_bytes().to_vec();
    data.extend_from_slice(&base.encode());
    data.extend_from_slice(&[0; size_of::<Signature>()]);
    data.push(bitmap);
    let replies = bitmap.count_ones() as usize * CosignResponse::SIZE;
    let roots = root_count(old, base.tree_size()).unwrap() * size_of::<Hash>();
    data.resize(data.len() + replies + roots, 0xab);
    data
}

struct Frames {
    chunks: VecDeque<Bytes>,
    withhold: bool,
}

impl hyper::body::Body for Frames {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<std::io::Result<Frame<Bytes>>>> {
        let data = self.chunks.pop_front();
        assert!(
            data.is_some() || !self.withhold,
            "polled past a decision boundary"
        );
        Poll::Ready(data.map(|bytes| Ok(Frame::data(bytes))))
    }
}

fn input(bytes: Vec<u8>, width: usize, withhold: bool) -> Reader {
    let chunks = bytes.chunks(width).map(Bytes::copy_from_slice).collect();
    Reader::new(HttpBody::new(Frames { chunks, withhold }), None).unwrap()
}

#[tokio::test]
async fn header_checks_precede_request_tail() {
    let pins = pins();
    let size = 4868;
    for target in [body(0, 0), body(120, 99), body(u64::MAX, u64::MAX)] {
        let base = target.tree_size();
        for flag in [0, 1] {
            let raw = header(base, &target, flag);
            assert_eq!(raw.len(), size);
            let h = input(raw.clone(), 1, true).header().await.unwrap();
            assert_eq!(h.verify(&pins), Ok(target.clone()));
            assert_eq!(h.base, base);
            assert_eq!(h.catchup, flag == 1);
            for len in [0, 7, 8 + Body::SIZE - 1, 8 + Body::SIZE, size - 2, size - 1] {
                assert!(matches!(
                    input(raw[..len].to_vec(), 17, false).header().await,
                    Err(BAD)
                ));
            }
            let mut bad = raw.clone();
            bad[size - 2] ^= 1;
            assert_eq!(
                input(bad, 71, true).header().await.unwrap().verify(&pins),
                Err(BAD)
            );
        }
    }
    let target = body(120, 99);
    for wire in [header(121, &target, 0), header(120, &target, 2)] {
        assert_eq!(
            input(wire, 35, true).header().await.unwrap().verify(&pins),
            Err(BAD)
        );
    }
    // Invalid root positions and population take precedence over a bad signature.
    let mut wire = header(120, &target, 0);
    for offset in [136, 144, 152, 224] {
        let mut invalid = wire.clone();
        invalid[8 + offset] = 0xff;
        assert_eq!(
            input(invalid, 257, true)
                .header()
                .await
                .unwrap()
                .verify(&pins),
            Err(StatusCode::UNPROCESSABLE_ENTITY)
        );
    }
    wire[8 + 136] = 0xff;
    wire[8] ^= 1;
    assert_eq!(
        input(wire, 107, true).header().await.unwrap().verify(&pins),
        Err(StatusCode::NOT_FOUND)
    );
}

#[tokio::test]
async fn event_budgets_before_proof_and_before_replies() {
    let pins = pins();
    for n in [9294, 9295, u64::MAX] {
        let wire = header(0, &body(n, 1), 0);
        let h = input(wire, 23, true).header().await.unwrap();
        assert_eq!(
            h.verify(&pins).map(|_| ()),
            if n == 9294 { Ok(()) } else { Err(LARGE) }
        );
    }

    let base = body(10230, 6000);
    let catchup = proof(&base, 10000, 0xe0);
    assert_eq!(catchup.len(), 19285);
    for n in [9291, 9292] {
        let target = body(10230 + n, 6000);
        for needed in [false, true] {
            let mut wire = header(10230, &target, 1);
            assert_eq!(wire.len(), 4868);
            let len = if n == 9291 {
                catchup.len()
            } else {
                8 + Body::SIZE + size_of::<Signature>() + 1
            };
            wire.extend_from_slice(&catchup[..len]);
            let mut reader = input(wire, 19, n == 9292);
            let h = reader.header().await.unwrap();
            assert_eq!(h.verify(&pins), Ok(target.clone()));
            let old = reader.old(h.base).await.unwrap();
            let result = reader.proof(&h, &target, &pins, old, needed).await;
            if n == 9292 {
                assert_eq!(result, Err(LARGE));
            } else {
                if needed {
                    assert_eq!(
                        result.unwrap().unwrap(),
                        &catchup[8..catchup.len() - 8 * 64]
                    );
                    assert_eq!(reader.roots(old, h.base).await.unwrap(), [[0xab; 64]; 8]);
                } else {
                    assert!(result.unwrap().is_none());
                }
                assert!(reader.finish(Tail::Duplicate).await.unwrap().is_empty());
            }
        }
    }
}

#[tokio::test]
async fn proof_boundaries_and_redundant_framing() {
    let pins = pins();
    let target = body(1100, 800);
    let h = input(header(100, &target, 1), 300, true)
        .header()
        .await
        .unwrap();
    h.verify(&pins).unwrap();
    for old in [99u64, 100, 101] {
        let mut reader = input(old.to_be_bytes().to_vec(), 1, true);
        assert_eq!(
            reader.old(h.base).await,
            if old == 99 { Ok(old) } else { Err(BAD) }
        );
    }
    assert_eq!(input(vec![0; 7], 7, false).old(h.base).await, Err(BAD));

    let mut wire = proof(&body(100, 80), 90, 0x80);
    let roots = root_count(90, 100).unwrap() * 64;
    // A required proof must be returned without polling for a single root.
    let mut reader = input(wire[..wire.len() - roots].to_vec(), 37, true);
    let old = reader.old(h.base).await.unwrap();
    let cert = reader
        .proof(&h, &target, &pins, old, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cert, &wire[8..wire.len() - roots]);
    assert!(pins.verify(&cert).is_err());
    let mut reader = input(wire[..wire.len() - 1].to_vec(), 37, false);
    let old = reader.old(h.base).await.unwrap();
    assert_eq!(reader.proof(&h, &target, &pins, old, false).await, Err(BAD));

    // Ignore invalid bounds, insufficient quorum, invalid signatures and
    // corrupt roots in a redundant proof. Leave the validation bytes alone.
    wire[8 + 144] = 0xff;
    wire[8 + 224] = 0xff;
    wire.extend_from_slice(b"next");
    for width in [1, 19, wire.len()] {
        let mut reader = input(wire.clone(), width, false);
        let old = reader.old(h.base).await.unwrap();
        assert_eq!(reader.proof(&h, &target, &pins, old, false).await, Ok(None));
        assert_eq!(reader.finish(Tail::Direct).await.unwrap(), b"next");
    }
    let bitmap = 8 + Body::SIZE + size_of::<Signature>();
    wire[bitmap] |= 1;
    for needed in [false, true] {
        let mut reader = input(wire[..=bitmap].to_vec(), 1024, true);
        let old = reader.old(h.base).await.unwrap();
        assert_eq!(
            reader.proof(&h, &target, &pins, old, needed).await,
            Err(BAD)
        );
    }
}

#[tokio::test]
async fn maximum_extension_consumes_exactly_the_roots() {
    let pins = pins();
    let target = body(u64::MAX, u64::MAX);
    let h = input(header(u64::MAX, &target, 1), 100, true)
        .header()
        .await
        .unwrap();
    h.verify(&pins).unwrap();
    let mut wire = proof(&target, 1, 0xf0);
    let tail = wire.len() - 126 * 64;
    assert_eq!(tail, 8 + pins.max_certificate_len());
    for (i, root) in wire[tail..].as_chunks_mut::<64>().0.iter_mut().enumerate() {
        root.fill(i as u8);
    }
    let mut reader = input(wire, 111, false);
    let old = reader.old(h.base).await.unwrap();
    let cert = reader
        .proof(&h, &target, &pins, old, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cert.len(), pins.max_certificate_len());
    let roots = reader.roots(old, h.base).await.unwrap();
    assert_eq!(roots.len(), 126);
    for (i, root) in roots.iter().enumerate() {
        assert_eq!(*root, [i as u8; 64]);
    }
    reader.finish(Tail::Renewal).await.unwrap();
}

#[tokio::test]
async fn complete_http_framing_and_request_cap() {
    let cap = MAX_BATCH_BYTES as u64;
    assert!(matches!(
        Reader::new(HttpBody::empty(), Some(cap + 1)),
        Err(LARGE)
    ));
    let pins = pins();
    let target = body(120, 20);
    let mut first = header(100, &target, 1);
    first.extend_from_slice(&proof(&body(100, 18), 90, 0xe0));
    let block = Bytes::from_static(&[42; 65536]);
    for (extra, declared, mode) in [
        (0, None, Tail::Duplicate),
        (1, None, Tail::Duplicate),
        (0, Some(cap), Tail::Duplicate),
        (0, None, Tail::Direct),
        (1, None, Tail::Direct),
    ] {
        let mut chunks = VecDeque::from([Bytes::copy_from_slice(&first), Bytes::new()]);
        let mut left = MAX_BATCH_BYTES - first.len() + extra;
        while left > 0 {
            let n = left.min(block.len());
            chunks.push_back(block.slice(..n));
            left -= n;
        }
        let mut reader = Reader::new(
            HttpBody::new(Frames {
                chunks,
                withhold: false,
            }),
            declared,
        )
        .unwrap();
        let h = reader.header().await.unwrap();
        h.verify(&pins).unwrap();
        let old = reader.old(h.base).await.unwrap();
        reader.proof(&h, &target, &pins, old, false).await.unwrap();
        let expected = match mode {
            Tail::Direct => MAX_BATCH_BYTES - first.len(),
            _ => 0,
        };
        let result = reader.finish(mode).await.map(|bytes| bytes.len());
        assert_eq!(result, if extra == 0 { Ok(expected) } else { Err(LARGE) });
    }
    for declared in [0, 2] {
        let reader = Reader::new(HttpBody::from(vec![1]), Some(declared)).unwrap();
        assert_eq!(reader.finish(Tail::Duplicate).await, Err(BAD));
    }
    assert_eq!(
        input(vec![1], 1, true).finish(Tail::Renewal).await,
        Err(BAD)
    );
    assert!(
        input(vec![], 1, false)
            .finish(Tail::Renewal)
            .await
            .unwrap()
            .is_empty()
    );
}
