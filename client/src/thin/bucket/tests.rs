use super::*;
use crate::thin::{
    Network, Owner,
    net::tests::{Origin, binary_response, deployment},
};
use actual_trash_keys::{
    DecapsulationKey1024, SigningRequest,
    directory::{Directory, verify_group},
};
use std::time::Duration;
use tokio::time::timeout;
use verified_garbage::mldsa87::SigningKey87;

fn coverage(size: u64, value: Value) -> Coverage {
    let mut entry = Entry::empty(Identity::from_bytes([0; 64]));
    entry.leaf.modified = size;
    entry.leaf.value = value;
    Coverage {
        entry: Some(entry),
        size: Some(size),
        ..Coverage::default()
    }
}

#[test]
fn prefix_cutoff_and_omissions() -> Result<()> {
    let mut profile = Profile::default();
    let a = Identity::from_bytes([0xab; 64]);
    let b = Identity::from_bytes([0xa0; 64]);
    let path = Prefix::new(a, 4)?;
    assert_eq!(prefix(Prefix::new(a, 0)?), "-");
    assert_eq!(prefix(path), "1010");
    assert_eq!(prefix(Prefix::new(a, 9)?), "101010111");
    profile
        .contacts
        .insert(Identity::from_bytes([0xbb; 64]), Coverage::default());
    profile.contacts.insert(
        a,
        coverage(
            12,
            Value::Revoked {
                index: 6,
                count: 1,
                hash: [3; 64],
            },
        ),
    );
    profile.owners.insert(
        a,
        Owner {
            audit: coverage(10, Value::Absent),
            ..Owner::default()
        },
    );
    profile.owners.insert(
        b,
        Owner {
            audit: coverage(7, Value::Absent),
            ..Owner::default()
        },
    );
    assert_eq!(cutoff(&profile, path)?, 7);
    let mut entries = BTreeMap::new();
    omissions(&profile, path, 7, false, &mut entries)?;
    assert!(entries.is_empty());
    assert!(omissions(&profile, path, 6, false, &mut entries).is_err());
    assert!(omissions(&profile, path, 7, true, &mut entries).is_err());
    profile.contacts.insert(b, Coverage::default());
    assert_eq!(cutoff(&profile, path)?, 0);
    profile.contacts.remove(&a);
    omissions(&profile, path, 0, true, &mut entries)?;
    assert_eq!(entries, [(a, Entry::empty(a)), (b, Entry::empty(b))].into());
    Ok(())
}

#[test]
fn effective_entries_across_gaps_and_history_only_changes() -> Result<()> {
    let hash = [1; 64];
    let active = |index, seq, hash, ek_hash| Value::Active {
        index,
        seq,
        hash,
        ek_hash,
    };
    let revoked = |index, count, hash| Value::Revoked { index, count, hash };
    let saved = active(99, 2, hash, None);
    let old = coverage(100, saved);
    let next = |value| coverage(105, value).entry.unwrap();
    let check = |value| continuity(&old, &next(value), Some(hash));
    check(saved)?;
    for invalid in [
        Value::Absent,
        active(99, 2, [2; 64], None),
        active(100, 2, hash, None),
        active(102, 1, [2; 64], None),
        active(102, 3, [2; 64], None),
        active(102, 6, [2; 64], None),
        revoked(99, 4, [2; 64]),
        revoked(102, 3, [2; 64]),
        revoked(102, 7, [2; 64]),
    ] {
        assert!(check(invalid).is_err(), "{invalid:?}");
    }
    let rotation = active(102, 3, [2; 64], Some([3; 64]));
    assert!(continuity(&old, &next(rotation), Some([2; 64])).is_err());
    check(rotation)?;
    check(active(102, 4, [2; 64], None))?;
    check(active(102, 5, [2; 64], None))?;
    for count in 4..=6 {
        check(revoked(102, count, [2; 64]))?;
    }
    let terminal = coverage(100, revoked(99, 2, hash));
    continuity(&terminal, &next(revoked(99, 2, hash)), None)?;
    for changed in [
        Value::Absent,
        revoked(100, 3, [2; 64]),
        revoked(99, 2, [2; 64]),
        rotation,
    ] {
        assert!(continuity(&terminal, &next(changed), None).is_err());
    }
    Ok(())
}

fn event(seed: u8, revoke: bool, encrypted: bool) -> Vec<u8> {
    let key = SigningKey87::from_seed(&[seed; 32]).unwrap();
    let dk = encrypted.then(|| DecapsulationKey1024::from_seed(&[seed; 64]).unwrap());
    let request = if revoke {
        SigningRequest::revoke(key.verifying_key())
    } else {
        SigningRequest::publish(key.verifying_key(), None, dk.as_ref()).unwrap()
    };
    let signature = key.sign(request.message(), request.context()).unwrap();
    request.finish(&signature).unwrap()
}

fn responses(events: &[Vec<u8>]) -> Result<(Bucket, Vec<Vec<u8>>)> {
    let mut tree = Directory::default();
    for raw in events {
        tree.append(&Event::parse(raw)?.verify()?)?;
    }
    let group = Prefix::new(Identity::from_bytes([0; 64]), 0)?;
    let bucket = verify_group(
        tree.size(),
        tree.root(),
        tree.population(),
        group,
        &tree.group_proof(group)?,
    )?[0];
    let mut traversal = bucket.openings();
    let mut batches = Vec::new();
    let mut rank = 0usize;
    while let Some((leaf, proof)) = tree.next_opening(&mut traversal)? {
        if rank == 0 || rank.is_power_of_two() {
            batches.push(Vec::new());
        }
        rank += 1;
        let out = batches.last_mut().unwrap();
        if let Some(index) = leaf.value.index() {
            out.extend_from_slice(&events[index as usize]);
            out.extend_from_slice(&index.to_be_bytes());
            if let Value::Revoked { count, .. } = leaf.value {
                out.extend_from_slice(&count.to_be_bytes());
            }
        } else {
            out.push(0);
            out.extend_from_slice(leaf.id.as_bytes());
        }
        out.extend_from_slice(&leaf.head);
        out.extend_from_slice(&proof);
    }
    Ok((bucket, batches))
}

async fn fetch(
    origin: &mut Origin,
    store: &mut ClientStore<'_>,
    bucket: Bucket,
    batches: Vec<Vec<u8>>,
) -> Result<BTreeMap<Identity, Entry>> {
    let network = Network::new(&store.deployment, &[])?;
    let session = network.directory(&store.deployment, 0)?;
    let digest = Identity::from_bytes(bucket.summary().digest);
    let base = format!("/bucket/-/{digest}");
    let covered = cutoff(&store.profile, bucket.prefix())?;
    let count = bucket
        .positions()
        .into_iter()
        .filter(|&p| p > covered)
        .count();
    timeout(Duration::from_secs(5), async {
        let (found, ()) = tokio::join!(lookup(store, &session, bucket), async {
            let mut replies = origin.first_round(&base, count).await;
            // On early failure, leave later responses pending until cancelled.
            let pending = replies.split_off(batches.len());
            for (reply, bytes) in replies.into_iter().zip(batches).rev() {
                reply.send(binary_response(bytes)).unwrap();
                tokio::task::yield_now().await;
            }
            for mut reply in pending {
                reply.closed().await;
            }
        });
        found
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn progressive_reads_and_immediate_protection() -> Result<()> {
    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let dir = tempfile::tempdir()?;
    let mut store = ClientStore::create(
        dir.path().join("profile"),
        deployment("http://log.test", &url),
    )?;
    let revoked = event(3, true, false);
    let active = event(4, false, true);
    let owner = Event::parse(&active)?.identity();
    let contact = Event::parse(&revoked)?.identity();
    let missing = Identity::from_bytes([5; 64]);
    store.pin_contact("contact", contact)?;
    store.pin_contact("absent", missing)?;
    store.register_own(owner)?;
    let (empty, none) = responses(&[])?;
    let found = fetch(&mut origin, &mut store, empty, none).await?;
    assert_eq!(found[&missing], Entry::empty(missing));
    let (bucket, batches) = responses(&[
        event(7, false, false),
        event(8, false, false),
        active,
        revoked.clone(),
        event(3, false, false),
    ])?;
    // A response ending exactly at the signature must install the
    // revocation before the missing index is detected.
    assert!(
        fetch(&mut origin, &mut store, bucket, vec![revoked.clone()])
            .await
            .is_err()
    );
    assert_eq!(store.revocation(contact), Some(revoked.as_slice()));
    let mut wrong_count = batches[0].clone();
    wrong_count[revoked.len() + 15] ^= 2;
    for bytes in [
        vec![3],
        wrong_count,
        batches[0][..batches[0].len() - 1].to_vec(),
    ] {
        assert!(
            fetch(&mut origin, &mut store, bucket, vec![bytes])
                .await
                .is_err()
        );
    }
    assert_eq!(store.revocation(contact), Some(revoked.as_slice()));
    assert_eq!(store.owners()[&owner].pending, 0);
    let mut invalid_tag = batches[..2].to_vec();
    invalid_tag[1][0] = 4;
    assert!(matches!(
        fetch(&mut origin, &mut store, bucket, invalid_tag).await,
        Err(Error::InvalidEvent)
    ));
    assert_eq!(store.owners()[&owner].pending, 0);
    let mut short = batches.clone();
    short[2].pop();
    assert!(fetch(&mut origin, &mut store, bucket, short).await.is_err());
    assert_eq!(store.owners()[&owner].pending, 3);
    assert_eq!(store.contact(contact).unwrap().size, None);
    let mut extra = batches.clone();
    extra[2].push(0);
    assert!(fetch(&mut origin, &mut store, bucket, extra).await.is_err());
    let found = fetch(&mut origin, &mut store, bucket, batches).await?;
    assert_eq!(found.len(), 3);
    assert_eq!(found[&contact].leaf.modified, 5);
    assert_eq!(found[&contact].leaf.value.index(), Some(3));
    assert!(found[&owner].key.is_some());
    assert_eq!(found[&missing], Entry::empty(missing));
    Ok(())
}

#[tokio::test]
async fn require_complete_rounded_response_past_cutoff() -> Result<()> {
    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let dir = tempfile::tempdir()?;
    let mut store = ClientStore::create(
        dir.path().join("profile"),
        deployment("http://log.test", &url),
    )?;
    let raw = [6, 8, 7, 9].map(|seed| event(seed, false, false));
    let (bucket, batches) = responses(&raw)?;
    let id = Identity::from_bytes([11; 64]);
    store.pin_contact("absent", id)?;
    for (size, n) in [(4, 0), (3, 1), (2, 2)] {
        store.profile.contacts.insert(
            id,
            Coverage {
                size: Some(size),
                entry: Some(Entry::empty(id)),
                ..Coverage::default()
            },
        );
        let found = fetch(&mut origin, &mut store, bucket, batches[..n].to_vec()).await?;
        assert!(found.is_empty());
    }
    // /2 must supply both ranks 3 and 4, even though rank 3 alone gets
    // the next maximum down to the contact's committed size.
    store.profile.contacts.get_mut(&id).unwrap().size = Some(1);
    let mut short = batches.clone();
    let pos = short[2]
        .windows(raw[0].len())
        .position(|window| window == raw[0])
        .unwrap();
    // Rank 3 opens an ordinary singleton. Its two-byte depth field ends
    // exactly where the next event starts, with no intervening bitmap.
    assert_eq!(pos, raw[1].len() + 8 + 64 + 2);
    short[2].truncate(pos);
    assert!(fetch(&mut origin, &mut store, bucket, short).await.is_err());
    let mut invalid = batches.clone();
    invalid[2][pos + raw[0].len() - 1] ^= 1;
    assert!(matches!(
        fetch(&mut origin, &mut store, bucket, invalid).await,
        Err(Error::InvalidEvent)
    ));
    let found = fetch(&mut origin, &mut store, bucket, batches).await?;
    assert_eq!(found[&id], Entry::empty(id));
    Ok(())
}

#[test]
fn offsets_stop_after_the_last_batch() {
    assert!(offsets().eq(std::iter::once(0).chain((0..64).map(|i| 1u64 << i))));
}

#[tokio::test]
async fn first_round_uses_shared_cutoff_then_doubles_serially() -> Result<()> {
    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let dir = tempfile::tempdir()?;
    let mut store = ClientStore::create(
        dir.path().join("profile"),
        deployment("http://log.test", &url),
    )?;
    let raw: Vec<_> = (1..=9).map(|seed| event(seed, false, false)).collect();
    let (bucket, batches) = responses(&raw)?;
    let contact = Identity::from_bytes([1; 64]);
    let owner = Identity::from_bytes([2; 64]);
    store.pin_contact("absent", contact)?;
    store.register_own(owner)?;
    store.profile.contacts.get_mut(&contact).unwrap().size = Some(9);
    let session = Network::new(&store.deployment, &[])?;
    let session = session.directory(&store.deployment, 0)?;
    let base = format!(
        "/bucket/-/{}",
        Identity::from_bytes(bucket.summary().digest)
    );
    // As in a refresh, start with an established HTTP/2 connection.
    origin
        .exchange(
            "/proof",
            binary_response(""),
            crate::thin::net::get(&session, "/proof", 0),
        )
        .await?;
    for (cutoff, first, total) in [
        (9, 0, 0),
        (8, 1, 1),
        (7, 2, 2),
        (6, 3, 3),
        (5, 3, 3),
        (4, 3, 4),
        (0, 3, 5),
    ] {
        store.profile.owners.get_mut(&owner).unwrap().audit.size = Some(cutoff);
        let serve = async {
            let replies = origin.first_round(&base, first).await;
            // No /4 or later request before the complete first round.
            origin.expect_idle().await;
            for (i, reply) in replies.into_iter().enumerate().rev() {
                reply.send(binary_response(batches[i].clone())).unwrap();
                tokio::task::yield_now().await;
            }
            for (i, bytes) in batches.iter().enumerate().take(total).skip(first) {
                origin
                    .respond(
                        &format!("{base}/{}", 1 << (i - 1)),
                        binary_response(bytes.clone()),
                    )
                    .await;
            }
        };
        let (found, ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(lookup(&mut store, &session, bucket), serve)
        })
        .await
        .unwrap();
        let found = found?;
        assert_eq!(found.contains_key(&contact), cutoff == 0);
    }
    assert_eq!(origin.connections(), 1);
    Ok(())
}
