//! What a look at the channel offers this helper, over a real server on this machine.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;

use bma_types::Code;
use bma_update::verify::Refused;
use bma_update::{UpdateError, Updater};
use support::{World, key, now};

#[tokio::test]
async fn a_newer_release_is_offered_and_remembered() {
    let world = World::new().await;
    let updater = world.updater();
    let offer = updater.check(None).await.unwrap().unwrap();
    assert_eq!(offer.version.to_string(), "2.0.0");
    assert!(offer.reached);
    let record = updater.records().read().unwrap();
    assert_eq!((record.serial, record.signed_at), (3, world.spec.signed_at));
    assert_eq!(record.problem, None);
}

#[tokio::test]
async fn a_lower_version_and_the_same_are_never_offered() {
    let mut world = World::new().await;
    for version in ["0.9.9", "1.0.0"] {
        world.spec.version = version.to_owned();
        world.publish();
        assert!(
            world.updater().check(None).await.unwrap().is_none(),
            "{version}"
        );
    }
}

/// What was seen counts in the next process too.
#[tokio::test]
async fn an_older_manifest_and_older_keys_are_refused_after_a_restart() {
    let mut world = World::new().await;
    let first = world.spec.clone();
    world.spec.serial = 4;
    world.spec.online = key();
    world.spec.manifest_signer = world.spec.online.clone();
    world.publish();
    world.updater().check(None).await.unwrap();

    // The keys from before the rotation, with a manifest the old key signed today.
    world.spec = first.clone();
    world.publish();
    let refused = world.updater().check(None).await.unwrap_err();
    assert!(matches!(
        refused,
        UpdateError::Refused(Refused::KeysReplayed)
    ));

    // The new keys, with a manifest from before the last one.
    world.spec.serial = 4;
    world.spec.signed_at -= 60;
    world.publish();
    let refused = world.updater().check(None).await.unwrap_err();
    assert!(matches!(
        refused,
        UpdateError::Refused(Refused::ManifestOlder)
    ));
    let problem = world.updater().records().read().unwrap().problem;
    assert_eq!(problem.unwrap(), Refused::ManifestOlder.to_string());
}

#[tokio::test]
async fn a_build_without_a_root_key_asks_nobody_and_takes_nothing() {
    let world = World::new().await;
    let mut config = world.config();
    config.release.root = None;
    let updater = Updater::new(config);
    assert!(matches!(updater.check(None).await, Err(UpdateError::NoKey)));
    assert!(matches!(updater.asked().await, Err(UpdateError::NoKey)));
    assert!(!updater.auto());
    assert!(world.asked.lock().unwrap().is_empty());
    let said = updater.doctor();
    assert!(said[0].1.contains("carries no release key"), "{said:?}");
}

#[tokio::test]
async fn a_release_in_steps_has_not_reached_everybody() {
    let mut world = World::new().await;
    world.spec.rollout = 0;
    world.publish();
    let offer = world.updater().check(Some("hlp_1")).await.unwrap().unwrap();
    assert!(!offer.reached);
    // One that may do no work until it is updated does not wait.
    world.spec.min_supported = "1.0.1".to_owned();
    world.publish();
    let updater = world.updater();
    let offer = updater.check(Some("hlp_1")).await.unwrap().unwrap();
    assert!(offer.reached && updater.too_old());
    assert!(world.updater().too_old(), "also after a restart");
}

#[tokio::test]
async fn doctor_shows_a_frozen_channel() {
    let mut world = World::new().await;
    let frozen = |updater: &Updater| {
        let found = updater.doctor();
        found
            .iter()
            .any(|(fine, what, _)| !fine && what.contains("nothing newer than"))
    };
    let updater = world.updater();
    updater.check(None).await.unwrap();
    assert!(!frozen(&updater));
    let updater = world.updater();
    updater
        .records()
        .change(|record| record.signed_at = 0)
        .unwrap();
    world.spec.signed_at = now() - 32 * 24 * 60 * 60;
    world.publish();
    updater.check(None).await.unwrap();
    assert!(frozen(&updater), "{:?}", updater.doctor());
}

/// The root's word for a new key counts from the moment it is here, also beside a manifest that does
/// not hold: the two files are fetched one after the other, and somebody may hold the second back.
#[tokio::test]
async fn the_key_before_a_rotation_is_refused_once_the_new_one_was_named() {
    let mut world = World::new().await;
    let before = world.spec.clone();
    world.spec.serial = 4;
    world.spec.online = key();
    world.publish();
    let refused = world.updater().check(None).await.unwrap_err();
    let why = Refused::ManifestSignature;
    assert!(matches!(refused, UpdateError::Refused(was) if was == why));

    world.spec = before;
    world.publish();
    let refused = world.updater().check(None).await.unwrap_err();
    let why = Refused::KeysReplayed;
    assert!(matches!(refused, UpdateError::Refused(was) if was == why));
}

/// However often the cloud asks, and however many questions come at once, the channel is read once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_questions_at_once_are_one_look() {
    let world = World::new().await;
    let updater = Arc::new(world.updater());
    let asked: Vec<_> = (0..64)
        .map(|_| {
            let updater = Arc::clone(&updater);
            tokio::spawn(async move { updater.asked().await.unwrap() })
        })
        .collect();
    for answer in asked {
        assert_eq!(answer.await.unwrap(), Some("2.0.0".parse().unwrap()));
    }
    assert_eq!(world.asked.lock().unwrap().len(), 4, "the channel's files");
}

/// A manifest may name no host but the ones compiled in.
#[tokio::test]
async fn a_program_on_another_host_is_not_fetched() {
    let mut world = World::new().await;
    // The same server under its other name: only the host differs, not the port.
    world.spec.url = world.spec.url.replace("127.0.0.1", "localhost");
    world.publish();
    let updater = world.updater();
    let offer = updater.check(None).await.unwrap().unwrap();
    let refused = updater.stage(&offer).await.unwrap_err();
    assert!(
        matches!(refused, UpdateError::Fetch(Code::HostNotBound)),
        "{refused}"
    );
}
