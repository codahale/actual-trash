use super::*;
use crate::thin::net::{
    scenarios::{CERTS, deployment},
    tests::{Origin, binary_response},
};
use std::{cell::Cell, time::Duration};

#[tokio::test]
async fn retry_recovers_uncertain_pin_before_contacting_the_directory() -> Result<()> {
    use crate::thin::storage::fault::{self, Point};

    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let config = deployment(&url);
    let network = Network::new(&config, &[])?;
    let temp = tempfile::tempdir()?;
    let mut client = ClientStore::create(temp.path().join("client"), config.clone())?;
    let checkpoint = CERTS.bytes_vec("group_checkpoint");
    let cert = config.pins()?.verify(&checkpoint)?;
    let extension = cert.body().log_root().to_vec();
    fault::arm(Point::AfterPersist, 0);
    let (result, ()) = tokio::join!(
        client.refresh(
            &network,
            0,
            Selection::All,
            || panic!("uncertain commit"),
            |_| {}
        ),
        async {
            origin
                .respond("/checkpoint", binary_response(checkpoint.clone()))
                .await;
            origin
                .respond("/extension/0/32768", binary_response(extension))
                .await;
        }
    );
    assert!(matches!(result, Err(Error::CommitUnknown(_))));
    assert!(client.checkpoint().is_none());

    // The very first read fails. Recovery must already have restored both
    // components, even though this attempt never reaches the next commit.
    let retry = origin
        .exchange(
            "/checkpoint",
            binary_response(""),
            client.refresh(
                &network,
                0,
                Selection::All,
                || panic!("invalid response"),
                |_| {},
            ),
        )
        .await;
    assert!(matches!(retry, Err(Error::InvalidProof)));
    assert_eq!(client.checkpoint(), Some(checkpoint.as_slice()));
    cert.body()
        .check_frontier(client.profile.pin.frontier.as_ref().unwrap())?;
    Ok(())
}

#[tokio::test]
async fn remote_failures_warn_before_independent_work_and_preserve_its_warnings() -> Result<()> {
    for bad_group in [true, false] {
        let mut origin = Origin::new().await;
        let url = origin.url.clone();
        let config = deployment(&url);
        let network = Network::new(&config, &[])?;
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("client");
        let mut client = ClientStore::create(&path, config.clone())?;
        let [first, neighbor, other] = [0, 4, 128].map(|b| Identity::from_bytes([b; 64]));
        for (name, id) in [("first", first), ("neighbor", neighbor), ("other", other)] {
            client.pin_contact(name, id)?;
        }
        let checkpoint = CERTS.bytes_vec("group_checkpoint");
        let cert = config.pins()?.verify(&checkpoint)?;
        let root = Identity::from_bytes(cert.body().directory_root().digest);
        let extension = cert.body().log_root().to_vec();
        let warnings = Cell::new(0);
        let warned = tokio::sync::Notify::new();
        let stale = Cell::new(None);
        let serve = async {
            origin
                .respond("/checkpoint", binary_response(checkpoint.clone()))
                .await;
            origin
                .respond("/extension/0/32768", binary_response(extension))
                .await;
            let mut left = CERTS.bytes_vec("group_left");
            if bad_group {
                left[8] ^= 1;
            }
            origin
                .respond(&format!("/proof/{root}/0"), binary_response(left))
                .await;
            if !bad_group {
                let bucket = Identity::from_bytes(CERTS.bytes("group_bucket"));
                let mut replies = origin
                    .first_round(&format!("/bucket/000000/{bucket}"), 3)
                    .await;
                replies.remove(0).send(binary_response("")).unwrap();
                // The failed first opening must cancel the other two reads.
                for mut reply in replies {
                    reply.closed().await;
                }
            }
            // Withhold the independent proof until the caller has learned
            // of the failure. Waiting for the final result would deadlock.
            warned.notified().await;
            assert_eq!(warnings.get(), 1);
            assert_eq!(stale.get(), None);
            origin
                .respond(
                    &format!("/proof/{root}/1"),
                    binary_response(CERTS.bytes_vec("group_right")),
                )
                .await;
        };
        let refresh = client.refresh(
            &network,
            0,
            Selection::Contacts,
            || Some(if bad_group { 401 } else { 300 }),
            |warning| match warning {
                RefreshWarning::Lookup(_) => {
                    warnings.set(warnings.get() + 1);
                    warned.notify_one();
                }
                RefreshWarning::Contact(id, Status::StaleCheckpoint) => {
                    assert_eq!(stale.replace(Some(id)), None);
                    let saved = ClientStore::open(&path, config.clone()).unwrap();
                    assert_eq!(
                        saved.contact(id).unwrap().freshness.status,
                        Some(Status::StaleCheckpoint)
                    );
                }
                other => panic!("{other:?}"),
            },
        );
        let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(refresh, serve)
        })
        .await
        .unwrap();
        assert!(matches!(
            result,
            Err(Error::InvalidProof | Error::InvalidResponse)
        ));
        assert_eq!(warnings.get(), 1);
        let reopened = ClientStore::open(&path, config)?;
        assert_eq!(reopened.checkpoint(), Some(checkpoint.as_slice()));
        assert_eq!(reopened.contact(first).unwrap().size, None);
        assert_eq!(
            reopened.contact(neighbor).unwrap().size,
            (!bad_group).then_some(32768)
        );
        let last = reopened.contact(other).unwrap();
        assert_eq!(last.size, Some(32768));
        assert_eq!(last.entry, Some(Entry::empty(other)));
        assert_eq!(stale.get(), bad_group.then_some(other));
        assert_eq!(
            last.freshness.status,
            Some(if bad_group {
                Status::StaleCheckpoint
            } else {
                Status::Verified
            })
        );
    }
    Ok(())
}

#[tokio::test]
async fn concurrent_observation_restarts_from_the_durable_pin() -> Result<()> {
    let mut origin = Origin::new().await;
    let mut other = Origin::new().await;
    let urls = [origin.url.clone(), other.url.clone()];
    let mut config = deployment(&urls[0]);
    config.directories.push(&urls[1]);
    let network = Network::new(&config, &[])?;
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("client");
    let mut client = ClientStore::create(&path, config.clone())?;
    let id = Identity::from_bytes([128; 64]);
    client.pin_contact("tracked", id)?;
    let checkpoint = CERTS.bytes_vec("group_checkpoint");
    let cert = config.pins()?.verify(&checkpoint)?;
    let proof = format!(
        "/proof/{}/1",
        Identity::from_bytes(cert.body().directory_root().digest)
    );
    let extension = cert.body().log_root().to_vec();
    let group = CERTS.bytes_vec("group_right");
    let pinned = tokio::sync::Notify::new();
    let samples = Cell::new(0usize);
    let refresh = client.refresh(
        &network,
        0,
        Selection::Contacts,
        || {
            let n = samples.get();
            samples.set(n + 1);
            pinned.notify_one();
            Some([250, 310, 320][n])
        },
        |_| {},
    );
    let serve = async {
        origin
            .respond("/checkpoint", binary_response(checkpoint.clone()))
            .await;
        origin
            .respond("/extension/0/32768", binary_response(extension))
            .await;
        pinned.notified().await;
        // Commit a later observation while the original proof is outstanding.
        let mut concurrent = ClientStore::open(&path, config.clone()).unwrap();
        let (result, ()) = tokio::join!(
            concurrent.refresh(&network, 1, Selection::Contacts, || Some(300), |_| {}),
            async {
                other
                    .respond("/checkpoint", binary_response(checkpoint.clone()))
                    .await;
                other.respond(&proof, binary_response(group.clone())).await;
            }
        );
        assert_eq!(result.unwrap().contacts[&id], Status::Verified);
        assert_eq!(concurrent.contact(id).unwrap().freshness.local, Some(300));
        origin.respond(&proof, binary_response(group.clone())).await;
        origin
            .respond("/checkpoint", binary_response(checkpoint.clone()))
            .await;
        origin.respond(&proof, binary_response(group)).await;
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(refresh, serve)
    })
    .await
    .unwrap();
    assert_eq!(result?.contacts[&id], Status::Verified);
    assert_eq!(samples.get(), 3);
    assert_eq!(client.contact(id).unwrap().freshness.local, Some(320));
    Ok(())
}
