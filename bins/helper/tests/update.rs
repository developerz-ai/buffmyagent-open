//! An update of the real helper, as its service runs it: it finds a release, stops, tries it, and
//! installs it or goes on. And it is killed at each step of that, for real: a program that works is
//! at the installed path every time, and the next start goes on from there.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

#[path = "support/release.rs"]
mod release;
mod support;

use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use release::{Channel, NEW, says, version};
use support::seed::enrol;
use support::{Helper, ORG_A, World};
use tokio::io::{AsyncBufReadExt, BufReader};

/// As `bma_cli::exit::RESTART`: the service definitions name the number too.
const RESTART: i32 = 3;
const CONNECTS: &str = "echo online; cat >/dev/null";
/// Goes on for as long as the helper that started it, and no longer: one of these tests kills it.
const HANGS: &str = "while kill -0 $PPID 2>/dev/null; do sleep 0.1; done";

async fn world() -> World {
    let world = World::new().await;
    enrol(&world, "acme", ORG_A, Vec::new());
    world
}

async fn ended(mut helper: Helper) -> ExitStatus {
    tokio::time::timeout(Duration::from_secs(60), helper.child.wait())
        .await
        .expect("the helper did not end")
        .unwrap()
}

fn is_old(channel: &Channel) -> bool {
    let own = std::fs::read(env!("CARGO_BIN_EXE_buffmyagent")).unwrap();
    std::fs::read(channel.exe()).unwrap() == own
}

fn record(world: &World) -> serde_json::Value {
    let text = std::fs::read(world.state().join("update.json")).unwrap();
    serde_json::from_slice(&text).unwrap()
}

/// One life of the service's process: started, connected, and ended by itself for the update.
async fn finds_it(world: &World, channel: &Channel) {
    let helper = channel.start(world);
    let device = world.node.accept().await;
    assert_eq!(ended(helper).await.code(), Some(RESTART), "started again");
    drop(device);
    assert!(is_old(channel), "nothing changes before the trial");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_that_connects_is_installed_and_started() {
    let world = world().await;
    let new = version(&says(), "exit 0", CONNECTS);
    let channel = Channel::publish(&world, &new).await;
    finds_it(&world, &channel).await;
    assert_eq!(ended(channel.start(&world)).await.code(), Some(RESTART));
    assert_eq!(std::fs::read(channel.exe()).unwrap(), new);
    assert_eq!(channel.names(), ["buffmyagent"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_that_never_connects_leaves_the_old_one_running() {
    let world = world().await;
    let channel = Channel::publish(&world, &version(&says(), "exit 0", HANGS)).await;
    finds_it(&world, &channel).await;
    // The same process tries the new one, gives it up, and is the helper again.
    let helper = channel.start(&world);
    let mut device = world.node.accept().await;
    let hello = device.frame("hello").await;
    assert_eq!(hello["body"]["helper_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(hello["body"]["update"]["channel"], "stable");
    assert_eq!(hello["body"]["update"]["auto"], true);
    assert!(is_old(&channel));
    assert_eq!(channel.names(), ["buffmyagent"]);
    assert_eq!(record(&world)["tried"]["version"], NEW);
    // It is not tried again by itself: the helper looks every second here, and stays.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        helper.stop().await.success(),
        "told to stop, it ends with 0"
    );
}

/// The new version kills the old one with the signal nobody can hold off, at a moment of the update
/// that is its own: while it is asked for its version, while it tests itself, while it is tried,
/// and right after it connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn killed_at_any_step_a_program_that_works_is_installed() {
    let kill = "kill -9 $PPID; exit 0";
    let say = says();
    let steps = [
        ("version", version(kill, "exit 0", CONNECTS), false),
        ("self-test", version(&say, kill, CONNECTS), false),
        ("trial", version(&say, "exit 0", kill), true),
        (
            "connected",
            version(&say, "exit 0", "echo online; kill -9 $PPID; sleep 1"),
            true,
        ),
    ];
    for (step, new, tried) in steps {
        let world = world().await;
        let channel = Channel::publish(&world, &new).await;
        if tried {
            finds_it(&world, &channel).await;
            assert_eq!(
                ended(channel.start(&world)).await.code(),
                None,
                "{step}: killed"
            );
        } else {
            let helper = channel.start(&world);
            let _device = world.node.accept().await;
            assert_eq!(ended(helper).await.code(), None, "{step}: killed");
        }
        // Whatever the moment: after the rename it is the new program, before it the old one.
        let installed = std::fs::read(channel.exe()).unwrap();
        assert!(
            is_old(&channel) || installed == new,
            "{step}: no whole program"
        );
        if !is_old(&channel) {
            continue;
        }
        if !tried {
            // It would be downloaded, and the helper killed, again. That is this test's doing.
            let off = serde_json::json!({ "auto": false }).to_string();
            std::fs::write(world.state().join("update.json"), off).unwrap();
        }
        let helper = channel.start(&world);
        let _device = world.node.accept().await;
        assert!(helper.stop().await.success(), "{step}: the old one works");
        assert_eq!(channel.names(), ["buffmyagent"], "{step}: nothing is left");
    }
}

/// Killed while the new program is still arriving.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn killed_during_the_download_nothing_has_changed() {
    let world = world().await;
    let slow = version(&says(), HANGS, CONNECTS);
    let channel = Channel::publish(&world, &slow).await;
    let mut helper = channel.start(&world);
    let _device = world.node.accept().await;
    let new = channel.bin.join("buffmyagent.new");
    while !new.exists() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    helper.child.kill().await.unwrap();
    assert!(is_old(&channel));
}

/// What an old version asks of a new one, asked of this one: `crates/bma-update/src/trial.rs`. A
/// change that breaks this strands every helper that is installed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn this_version_passes_the_trial_of_the_one_before() {
    let world = world().await;
    let channel = Channel::publish(&world, b"").await;
    let said = channel.command(&world, &["version"]).output().await;
    let expected = format!("buffmyagent {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(said.unwrap().stdout, expected.as_bytes());
    let mut tests = channel.command(&world, &["self-test", "--without-daemon"]);
    let tested = tests.output().await.unwrap();
    let said = String::from_utf8(tested.stdout).unwrap();
    assert!(said.contains("ok    seal and open a canary"), "{said}");
    // The other row writes to the system's keystore, and the home folder of a test has none. On Linux
    // none answers, and `keys.bin` takes its place.
    if cfg!(target_os = "linux") {
        assert!(tested.status.success(), "{said}");
    }

    let mut trial = channel
        .command(&world, &["run", "--trial"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let _device = world.node.accept().await;
    let mut lines = BufReader::new(trial.stdout.take().unwrap()).lines();
    assert_eq!(lines.next_line().await.unwrap().unwrap(), "online");
    drop(trial.stdin.take());
    let ended = tokio::time::timeout(Duration::from_secs(20), trial.wait()).await;
    let ended = ended.expect("it goes on").unwrap();
    assert_eq!(ended.code(), Some(0));
}

/// The service must not start a helper again and again that has nothing to do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_nothing_enrolled_the_service_stays_down() {
    let world = World::new().await;
    let channel = Channel::publish(&world, b"").await;
    assert_eq!(ended(channel.start(&world)).await.code(), Some(0));

    enrol(&world, "acme", ORG_A, Vec::new());
    let first = channel.start(&world);
    let _device = world.node.accept().await;
    assert_eq!(
        ended(channel.start(&world)).await.code(),
        Some(1),
        "a second one is a failure: the first may be on its way out"
    );
    assert!(first.stop().await.success());
}
