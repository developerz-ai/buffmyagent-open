//! From an offer to an installed program, with shell scripts for programs. The installed one is
//! looked at after every case: it changes when, and only when, a new one connected.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

mod support;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bma_types::Code;
use bma_update::record::Tried;
use bma_update::updater::beside;
use bma_update::verify::Refused;
use bma_update::{Daemon, Outcome, UpdateError};
use support::{World, gzip, now};

/// A program that answers as version 2.0.0, and does `trial` when it is tried.
fn program(trial: &str) -> Vec<u8> {
    let text = format!(
        "#!/bin/sh\ncase \"$*\" in\n  version) echo 'buffmyagent 2.0.0' ;;\n  \
         'self-test --without-daemon') exit 0 ;;\n  'run --trial') {trial} ;;\n  *) exit 9 ;;\nesac\n"
    );
    text.into_bytes()
}

/// Connects, and stops when it is told to: `cat` ends with standard input.
const CONNECTS: &str = "echo online; cat >/dev/null";

async fn offering(packed: Vec<u8>) -> World {
    let mut world = World::new().await;
    world.spec.packed = packed;
    world.publish();
    world
}

fn installed(world: &World) -> Vec<u8> {
    std::fs::read(world.exe()).unwrap()
}

/// Nothing of the new program is there, and the old one is as it was.
fn untouched(world: &World) {
    assert_eq!(installed(world), b"the installed one");
    let names: Vec<_> = std::fs::read_dir(world.exe().parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["buffmyagent"], "something is left");
}

async fn staged(world: &World) -> Result<(), UpdateError> {
    let updater = world.updater();
    let offer = updater.check(None).await?.unwrap();
    let ready = updater.stage(&offer).await?;
    updater
        .records()
        .change(|record| record.ready = Some(ready))?;
    Ok(())
}

#[tokio::test]
async fn a_new_version_that_connects_is_installed() {
    let world = offering(gzip(&program(CONNECTS))).await;
    staged(&world).await.unwrap();
    assert_eq!(
        installed(&world),
        b"the installed one",
        "not before the trial"
    );
    let outcome = world.updater().try_ready().await.unwrap();
    assert_eq!(outcome, Some(Outcome::Installed("2.0.0".parse().unwrap())));
    assert_eq!(installed(&world), program(CONNECTS));
    let mode = std::fs::metadata(world.exe()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o755);
    assert_eq!(world.updater().try_ready().await.unwrap(), None, "once");
}

#[tokio::test]
async fn a_new_version_that_never_connects_leaves_the_old_one() {
    let version = "2.0.0".parse().unwrap();
    // It hangs, it ends at once, it says something else.
    for trial in ["exec sleep 60", "exit 1", "echo offline; cat >/dev/null"] {
        let world = offering(gzip(&program(trial))).await;
        staged(&world).await.unwrap();
        let mut config = world.config();
        config.times.connect = Duration::from_millis(300);
        let updater = bma_update::Updater::new(config);
        let outcome = updater.try_ready().await.unwrap();
        assert_eq!(outcome, Some(Outcome::NotOnline(version)), "{trial}");
        untouched(&world);
        let tried = updater.records().read().unwrap().tried.unwrap();
        assert_eq!((tried.version, tried.ended), (version, true));
        assert!(now().abs_diff(tried.at) < 60, "{tried:?}");
        let said = updater.doctor();
        assert!(
            said.iter()
                .any(|(fine, what, _)| !fine && what.contains("2.0.0 did not connect")),
            "{said:?}"
        );
    }
}

#[tokio::test]
async fn a_file_that_is_not_the_one_named_is_not_unpacked() {
    let mut world = offering(gzip(&program(CONNECTS))).await;
    let packed = world.spec.packed.clone();
    let refused = |outcome: Result<(), UpdateError>| match outcome.unwrap_err() {
        UpdateError::Refused(why) => Err(why),
        UpdateError::Fetch(code) => Ok(code),
        other => panic!("{other}"),
    };

    // Another file of the same length.
    world.put("/program.gz", gzip(&program("echo online; cat >/dev/nul1")));
    assert_eq!(refused(staged(&world).await), Err(Refused::Hash));
    untouched(&world);

    // One that goes on: it is not read past the size the manifest names.
    world.put("/program.gz", [packed.as_slice(), &[0; 4096]].concat());
    assert_eq!(
        refused(staged(&world).await),
        Ok(Code::HostResponseTooLarge)
    );
    untouched(&world);

    // One that ends early, with the hash of what is there.
    world.spec.size = Some(packed.len() + 1);
    world.publish();
    assert_eq!(refused(staged(&world).await), Err(Refused::Size));
    untouched(&world);
}

#[tokio::test]
async fn a_program_that_does_not_fit_is_not_tried() {
    let says = |version: &str| {
        String::from_utf8(program(CONNECTS))
            .unwrap()
            .replace("2.0.0", version)
            .into_bytes()
    };
    let fails = String::from_utf8(program(CONNECTS))
        .unwrap()
        .replace("exit 0", "exit 1")
        .into_bytes();
    for (what, packed) in [
        ("another version", gzip(&says("1.9.9"))),
        ("a failed self-test", gzip(&fails)),
        ("no program", gzip(b"text")),
        ("no gzip", b"text".to_vec()),
    ] {
        let world = offering(packed).await;
        let refused = staged(&world).await.unwrap_err();
        assert!(
            matches!(refused, UpdateError::Unfit(_)),
            "{what}: {refused}"
        );
        untouched(&world);
    }
}

/// A file that changed after it was checked is not started.
#[tokio::test]
async fn a_ready_program_that_changed_is_thrown_away() {
    let world = offering(gzip(&program(CONNECTS))).await;
    staged(&world).await.unwrap();
    std::fs::write(beside(&world.exe(), "new"), program("echo online")).unwrap();
    assert_eq!(world.updater().try_ready().await.unwrap(), None);
    untouched(&world);
}

#[tokio::test]
async fn a_package_is_never_replaced() {
    let world = offering(gzip(&program(CONNECTS))).await;
    let share = world.dir.path().join("share/buffmyagent");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("package"), "deb\n").unwrap();
    assert!(matches!(staged(&world).await, Err(UpdateError::Packaged)));
    assert!(!world.updater().auto());
    untouched(&world);
}

/// A daemon that is online and idle when the test says so.
struct Fake {
    online: AtomicBool,
    idle: AtomicBool,
}

impl Daemon for Fake {
    fn online(&self) -> bool {
        self.online.load(Ordering::SeqCst)
    }
    fn idle(&self) -> bool {
        self.idle.load(Ordering::SeqCst)
    }
}

/// Whether the loop asks for a stop within a moment.
async fn asks(world: &World, daemon: &Fake, service: bool) -> bool {
    let updater = world.updater();
    let kept = updater.keep_up(daemon, Some("hlp_1"), service);
    tokio::time::timeout(Duration::from_millis(1500), kept)
        .await
        .is_ok()
}

#[tokio::test]
async fn the_loop_takes_a_release_when_the_helper_is_online_and_idle() {
    let world = offering(gzip(&program(CONNECTS))).await;
    let daemon = Fake {
        online: AtomicBool::new(true),
        idle: AtomicBool::new(true),
    };
    assert!(
        !asks(&world, &daemon, false).await,
        "nobody would start it again"
    );
    assert_eq!(world.updater().records().read().unwrap().ready, None);

    daemon.idle.store(false, Ordering::SeqCst);
    assert!(!asks(&world, &daemon, true).await, "work goes first");
    daemon.idle.store(true, Ordering::SeqCst);
    daemon.online.store(false, Ordering::SeqCst);
    assert!(
        !asks(&world, &daemon, true).await,
        "offline, no trial says anything"
    );

    daemon.online.store(true, Ordering::SeqCst);
    assert!(asks(&world, &daemon, true).await);
    assert!(world.updater().records().read().unwrap().ready.is_some());
}

#[tokio::test]
async fn the_loop_takes_nothing_when_off_not_reached_or_tried_before() {
    let daemon = Fake {
        online: AtomicBool::new(true),
        idle: AtomicBool::new(true),
    };
    let mut world = offering(gzip(&program(CONNECTS))).await;
    let records = world.updater().records().clone();
    records.change(|record| record.auto = false).unwrap();
    assert!(!asks(&world, &daemon, true).await, "off");

    let version = "2.0.0".parse().unwrap();
    let tried = Some(Tried {
        version,
        ended: false,
        at: now() - 5000,
    });
    records
        .change(|record| (record.auto, record.tried) = (true, tried))
        .unwrap();
    assert!(
        !asks(&world, &daemon, true).await,
        "tried before, and cut off"
    );

    records.change(|record| record.tried = None).unwrap();
    world.spec.rollout = 0;
    world.publish();
    assert!(!asks(&world, &daemon, true).await, "not reached");
    let fetched = world.asked.lock().unwrap().clone();
    assert!(
        !fetched.iter().any(|path| path == "/program.gz"),
        "{fetched:?}"
    );
}

#[test]
fn the_new_program_lies_beside_the_installed_one() {
    let new = beside(Path::new("/home/p/.local/bin/buffmyagent"), "new");
    assert_eq!(new, Path::new("/home/p/.local/bin/buffmyagent.new"));
}
