#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! At rest: a canary in a stored body is absent from every file on disk, the directory is 0700 and
//! the files 0600, and exit removes them.

mod support;

use bma_capability::{Capability, Shutdown};
use bma_exec::HandleSink;
use bma_handles::Handles;
use bma_types::Code;
use support::{NOW, World, files, owner};

fn canary() -> Vec<u8> {
    // Built at run time, so the test source does not hold it either.
    format!("CANARY-{}-{}", "at-rest", std::process::id()).into_bytes()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_canary_in_a_stored_body_is_absent_from_the_files_on_disk() {
    let world = World::new();
    let canary = canary();
    // The canary across chunk boundaries and many times over, and a body that is only canary.
    let mut body = Vec::new();
    while body.len() < 3 * 64 * 1024 {
        body.extend_from_slice(b"padding ");
        body.extend_from_slice(&canary);
    }
    let me = owner(1, "p");
    let ids = [
        world.put(&me, &body),
        world.put(&me, &canary),
        world.put(&me, &body[65_530..65_560]),
    ];
    assert_eq!(
        world.store.read(&me, &ids[1], 0, 1024, NOW).unwrap(),
        &canary[..]
    );

    let stored = files(&world.state());
    assert_eq!(stored.len(), 3);
    for path in &stored {
        let bytes = std::fs::read(path).unwrap();
        assert!(
            !contains(&bytes, &canary),
            "{} holds the canary",
            path.display()
        );
        assert!(!contains(&bytes, b"padding"));
    }
}

#[cfg(unix)]
#[test]
fn the_directory_is_0700_and_the_files_0600() {
    use std::os::unix::fs::PermissionsExt;
    let world = World::new();
    world.put(&owner(1, "p"), b"body");
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&world.handles_dir()), 0o700);
    for path in files(&world.handles_dir()) {
        assert_eq!(mode(&path), 0o600);
    }
}

#[cfg(unix)]
#[test]
fn a_handles_directory_that_is_a_link_is_refused_at_open() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("keep"), b"not ours").unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir(&state).unwrap();
    std::os::unix::fs::symlink(&elsewhere, state.join("handles")).unwrap();
    let clock = support::FakeClock::at(NOW);
    let refused = bma_handles::Store::open(&state, bma_handles::Settings::default(), clock);
    assert_eq!(refused.unwrap_err(), Code::HelperEnrolmentInvalid);
    assert!(
        elsewhere.join("keep").exists(),
        "nothing behind the link was touched"
    );
}

#[tokio::test]
async fn exit_zeroizes_the_key_and_removes_every_file() {
    let world = World::new();
    let me = owner(1, "p");
    let id = world.put(&me, b"body");
    std::fs::write(world.handles_dir().join("stray"), b"x").unwrap();
    let cap = Handles::new(world.store.clone());
    cap.shutdown(&Shutdown::Exit).await;
    assert!(files(&world.handles_dir()).is_empty());
    assert_eq!(
        world.store.read(&me, &id, 0, 1, NOW).unwrap_err(),
        Code::BrokerHandleNotFound
    );
    assert_eq!(
        world.store.put_typed(&me, b"later", None, NOW).unwrap_err(),
        Code::HelperOffline
    );
    assert_eq!(cap.probe().handles_bytes, 0);
}
