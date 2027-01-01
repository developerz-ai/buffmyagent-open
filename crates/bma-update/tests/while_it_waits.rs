//! Between the look that finds a release and the moment it is put in place lies a download, a wait of
//! up to a day and a trial. What changes meanwhile counts.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

mod support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bma_update::record::Tried;
use bma_update::{Daemon, Outcome, UpdateError, Updater};
use support::{World, gzip, now};

const CONNECTS: &str = "echo online; cat >/dev/null";

fn program(version: &str, trial: &str) -> Vec<u8> {
    let text = format!(
        "#!/bin/sh\ncase \"$*\" in\n  version) echo 'buffmyagent {version}' ;;\n  \
         'self-test --without-daemon') exit 0 ;;\n  'run --trial') {trial} ;;\nesac\n"
    );
    text.into_bytes()
}

async fn offering(program: &[u8]) -> World {
    let mut world = World::new().await;
    world.spec.packed = gzip(program);
    world.publish();
    world
}

/// Downloads what the channel offers and has it wait for the next start.
async fn staged(world: &World) {
    let updater = world.updater();
    let offer = updater.check(None).await.unwrap().unwrap();
    let ready = Some(updater.stage(&offer).await.unwrap());
    let kept = updater.records().change(|record| record.ready = ready);
    kept.unwrap();
}

fn installed(world: &World) -> Vec<u8> {
    std::fs::read(world.exe()).unwrap()
}

/// Online, and idle when the test says so.
struct Busy(AtomicBool);

impl Daemon for Busy {
    fn online(&self) -> bool {
        true
    }
    fn idle(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Runs the loop beside `meanwhile`, after which the helper is idle: whether it asks for a restart.
async fn asks(world: &World, updater: &Updater, meanwhile: impl AsyncFnOnce()) -> bool {
    let daemon = Busy(AtomicBool::new(false));
    let keep = updater.keep_up(&daemon, Some("hlp_1"), true);
    let quiet = async {
        let new = bma_update::updater::beside(&world.exe(), "new");
        while !new.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        meanwhile().await;
        daemon.0.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(1500)).await;
    };
    tokio::select! {
        () = keep => true,
        () = quiet => false,
    }
}

#[tokio::test]
async fn a_release_that_is_taken_back_or_replaced_meanwhile_is_not_tried() {
    for (rollout, version, asked) in [(100, "2.0.0", true), (0, "2.0.0", false)] {
        let mut world = offering(&program("2.0.0", CONNECTS)).await;
        let updater = world.updater();
        let spec = &mut world.spec;
        (spec.rollout, spec.version) = (rollout, version.to_owned());
        spec.signed_at += 1;
        let publish = async || world.publish();
        assert_eq!(asks(&world, &updater, publish).await, asked, "{rollout}");
        let ready = updater.records().read().unwrap().ready;
        assert_eq!(ready.is_some(), asked, "{rollout}");
    }
    // Followed by another one: that is what is tried in the end, and not the first.
    let mut world = offering(&program("2.0.0", CONNECTS)).await;
    let updater = world.updater();
    world.spec.version = "2.0.1".to_owned();
    world.spec.packed = gzip(&program("2.0.1", CONNECTS));
    world.spec.signed_at += 1;
    let publish = async || world.publish();
    assert!(asks(&world, &updater, publish).await);
    let ready = updater.records().read().unwrap().ready.unwrap();
    assert_eq!(ready.version.to_string(), "2.0.1");
}

/// The install script put 3.0.0 in place while 2.0.0 waited, and the service starts 3.0.0.
#[tokio::test]
async fn a_release_that_waits_does_not_go_over_a_later_one() {
    let world = offering(&program("2.0.0", CONNECTS)).await;
    staged(&world).await;
    let later = program("3.0.0", CONNECTS);
    std::fs::write(world.exe(), &later).unwrap();
    let mut config = world.config();
    config.current = "3.0.0".parse().unwrap();
    assert_eq!(Updater::new(config).try_ready().await.unwrap(), None);
    assert_eq!(installed(&world), later);
}

/// `buffmyagent update` in a terminal, while the service tries a version.
#[tokio::test]
async fn nothing_is_downloaded_over_a_program_that_is_tried() {
    let world = offering(&program("2.0.0", &format!("sleep 1; {CONNECTS}"))).await;
    staged(&world).await;
    let (first, second) = (world.updater(), world.updater());
    let meanwhile = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let offer = second.check(None).await.unwrap().unwrap();
        second.stage(&offer).await
    };
    let (outcome, second) = tokio::join!(first.try_ready(), meanwhile);
    assert!(matches!(second, Err(UpdateError::Busy)), "{second:?}");
    assert!(matches!(outcome, Ok(Some(Outcome::Installed(_)))));
}

/// Whoever put it there: what is put in place is what was tried.
#[tokio::test]
async fn a_program_that_changed_during_its_trial_is_not_put_in_place() {
    let swapped = "echo '#!/bin/sh' >\"$0.x\"; mv \"$0.x\" \"$0\"";
    let world = offering(&program("2.0.0", &format!("{swapped}; {CONNECTS}"))).await;
    staged(&world).await;
    let refused = world.updater().try_ready().await.unwrap_err();
    assert!(matches!(refused, UpdateError::Unfit(_)), "{refused}");
    assert_eq!(installed(&world), b"the installed one");
}

/// Whether a new version connects is for the cloud to say too. So its no holds for some days, and not
/// for good.
#[tokio::test]
async fn a_version_that_did_not_connect_is_tried_again_after_some_days() {
    let world = offering(&program("2.0.0", CONNECTS)).await;
    let updater = world.updater();
    let days = world.config().times.again.as_secs();
    // The clock of the last one was wrong, and was set right.
    for (ago, ended, again) in [
        (0, true, false),
        (days - 60, true, false),
        (days + 60, true, true),
        (days + 60, false, false),
        (days * 9, false, false),
    ] {
        let version = "2.0.0".parse().unwrap();
        for at in [now() - ago, now() + ago] {
            let tried = Some(Tried { version, ended, at });
            let kept = updater.records().change(|record| record.tried = tried);
            kept.unwrap();
            let daemon = Busy(AtomicBool::new(true));
            let keep = updater.keep_up(&daemon, Some("hlp_1"), true);
            let asks = tokio::time::timeout(Duration::from_millis(800), keep).await;
            assert_eq!(asks.is_ok(), again, "{ago} s ago, ended: {ended}");
        }
    }
}
