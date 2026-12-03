#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The capability's stops and probe: a project kill drops that project's handles only, a full
//! kill and an eviction drop all, `probe` reports the bytes held, and a malformed body is refused
//! without being echoed.

mod support;

use bma_capability::{Capability, KillScope, Shutdown};
use bma_exec::{HandleOwner, HandleSession, HandleSink};
use bma_handles::Handles;
use bma_types::Code;
use serde_json::json;
use support::{NOW, World, call, owner, scope};

#[tokio::test]
async fn a_project_kill_drops_that_project_and_a_full_kill_drops_all() {
    let world = World::new();
    let cap = Handles::new(world.store.clone());
    let (a, b) = (owner(1, "a"), owner(1, "b"));
    let in_a = world.put(&a, b"one");
    let in_b = world.put(&b, b"two");
    assert_eq!(cap.probe().handles_bytes, 6);

    let stopped = cap
        .shutdown(&Shutdown::Kill(KillScope::Project("a".into())))
        .await;
    assert_eq!(stopped.survivors, 0);
    assert_eq!(
        world.store.read(&a, &in_a, 0, 3, NOW).unwrap_err(),
        Code::BrokerHandleNotFound
    );
    assert_eq!(world.store.read(&b, &in_b, 0, 3, NOW).unwrap(), &b"two"[..]);
    assert_eq!(cap.probe().handles_bytes, 3);

    // A run kill drops that run's handles only: not another run's, not a session's, not one
    // made outside any run.
    let run = |id: &str| HandleOwner {
        session: Some(HandleSession::Run(id.into())),
        ..b.clone()
    };
    let client = HandleOwner {
        session: Some(HandleSession::Client("run-1".into())),
        ..b.clone()
    };
    let of_run = world.put(&run("run-1"), b"r1");
    let of_other = world.put(&run("run-2"), b"r2");
    let of_client = world.put(&client, b"c");
    cap.shutdown(&Shutdown::Kill(KillScope::Runs(vec!["run-1".into()])))
        .await;
    assert!(world.store.read(&run("run-1"), &of_run, 0, 2, NOW).is_err());
    assert!(
        world
            .store
            .read(&run("run-2"), &of_other, 0, 2, NOW)
            .is_ok()
    );
    assert!(world.store.read(&client, &of_client, 0, 1, NOW).is_ok());
    assert_eq!(world.store.read(&b, &in_b, 0, 3, NOW).unwrap(), &b"two"[..]);
    world.store.drop_handle(&run("run-2"), &of_other);
    world.store.drop_handle(&client, &of_client);

    cap.shutdown(&Shutdown::Kill(KillScope::All)).await;
    assert_eq!(
        world.store.read(&b, &in_b, 0, 3, NOW).unwrap_err(),
        Code::BrokerHandleNotFound
    );
    assert!(support::files(&world.handles_dir()).is_empty());

    let again = world.put(&b, b"three");
    cap.shutdown(&Shutdown::Evict(Vec::new())).await;
    assert_eq!(
        world.store.read(&b, &again, 0, 3, NOW).unwrap_err(),
        Code::BrokerHandleNotFound
    );
}

#[tokio::test]
async fn drop_org_from_the_sink_drops_only_that_org() {
    let world = World::new();
    let one = world.put(&owner(1, "p"), b"one");
    let two = world.put(&owner(2, "p"), b"two");
    world.store.drop_org(owner(1, "p").org);
    assert!(world.store.read(&owner(1, "p"), &one, 0, 3, NOW).is_err());
    assert!(world.store.read(&owner(2, "p"), &two, 0, 3, NOW).is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_body_is_refused_without_its_values() {
    let world = World::new();
    let cap = Handles::new(world.store.clone());
    let org = scope(1, &world.state());
    let secretish = "do-not-echo-this-value";
    for body in [
        json!({ "handle": secretish }),
        json!({ "handle": 5, "project": secretish }),
        json!({ "handle": "h_x", "project": "" }),
        json!({ "handle": "h_x", "project": "p".repeat(129) }),
    ] {
        let refused = call(&cap, &org, "handle.stat", body).await.unwrap_err();
        assert_eq!(refused.code, Code::BrokerRequestInvalid);
        assert!(!format!("{refused:?}").contains(secretish));
    }
    let unknown_type = call(
        &cap,
        &org,
        "handle.copy",
        json!({ "handle": "h_x", "project": "p" }),
    )
    .await;
    assert!(unknown_type.is_err());
}

#[tokio::test]
async fn the_probe_sweeps_expired_handles_without_a_lookup() {
    let settings = bma_handles::Settings::new(60, 64 * 1024 * 1024, 32 * 1024 * 1024).unwrap();
    let world = World::with(settings);
    let cap = Handles::new(world.store.clone());
    world.put(&owner(1, "p"), b"expires");
    assert_eq!(cap.probe().handles_bytes, 7);
    world.clock.set(NOW + 61);
    // Nothing reads or writes: the periodic probe alone drops it and its file.
    assert_eq!(cap.probe().handles_bytes, 0);
    assert!(support::files(&world.handles_dir()).is_empty());
}
