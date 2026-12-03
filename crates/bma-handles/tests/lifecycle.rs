#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The capability's stops and probe: a project kill drops that project's handles only, a full
//! kill and an eviction drop all, `probe` reports the bytes held, and a malformed body is refused
//! without being echoed.

mod support;

use bma_capability::{Capability, KillScope, Shutdown};
use bma_exec::HandleSink;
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

    // A run kill has no run to match: handles carry org and project only.
    cap.shutdown(&Shutdown::Kill(KillScope::Runs(vec!["run".into()])))
        .await;
    assert_eq!(world.store.read(&b, &in_b, 0, 3, NOW).unwrap(), &b"two"[..]);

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
