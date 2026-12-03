#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The risky part: a read through a guessed or reused id. Another project, another org, an
//! unknown, malformed, dropped, expired or evicted id, and every id after a restart get the same
//! answer, through the sink and through the capability.

mod support;

use bma_exec::HandleSink;
use bma_handles::{Handles, Settings};
use bma_types::{Code, OrgId};
use serde_json::json;
use support::{NOW, World, call, not_found, owner, scope};

const BODY: &[u8] = b"{\"rows\":[1,2,3]}\nsecond line\n";

#[test]
fn another_project_and_another_org_get_the_unknown_id_answer() {
    let world = World::new();
    let mine = owner(1, "project-a");
    let id = world.put(&mine, BODY);
    assert_eq!(world.store.read(&mine, &id, 0, 4, NOW).unwrap(), &BODY[..4]);

    let other_project = owner(1, "project-b");
    let other_org = owner(2, "project-a");
    let unknown = format!("h_{}", "0".repeat(26));
    let answers = [
        world.store.read(&other_project, &id, 0, 4, NOW),
        world.store.read(&other_org, &id, 0, 4, NOW),
        world.store.read(&mine, &unknown, 0, 4, NOW),
        world.store.read(&mine, "h_../../x", 0, 4, NOW),
        world.store.read(&mine, "", 0, 4, NOW),
    ];
    for answer in answers {
        assert_eq!(answer.unwrap_err(), Code::BrokerHandleNotFound);
    }
    // A foreign drop neither drops nor tells.
    assert!(!world.store.drop_handle(&other_org, &id));
    assert!(!world.store.drop_handle(&other_project, &id));
    assert_eq!(world.store.read(&mine, &id, 0, 4, NOW).unwrap(), &BODY[..4]);
}

#[test]
fn after_restart_every_old_id_is_unknown_and_its_file_is_gone() {
    let mut world = World::new();
    let mine = owner(1, "p");
    let id = world.put(&mine, BODY);
    assert_eq!(support::files(&world.handles_dir()).len(), 1);
    world.restart();
    assert_eq!(
        world.store.read(&mine, &id, 0, 4, NOW).unwrap_err(),
        Code::BrokerHandleNotFound
    );
    assert!(support::files(&world.handles_dir()).is_empty());
}

#[test]
fn dropped_expired_and_evicted_ids_read_as_unknown() {
    let settings = Settings::new(60, 64 * 1024 * 1024, 32 * 1024 * 1024).unwrap();
    let world = World::with(settings);
    let mine = owner(1, "p");
    let dropped = world.put(&mine, BODY);
    assert!(world.store.drop_handle(&mine, &dropped));
    assert!(!world.store.drop_handle(&mine, &dropped));

    let expired = world.put(&mine, BODY);
    world.clock.set(NOW + 60);
    let big = vec![b'x'; 32 * 1024 * 1024];
    let evicted = world
        .store
        .put_typed(&mine, &big, None, NOW + 60)
        .unwrap()
        .id;
    world.store.put_typed(&mine, &big, None, NOW + 60).unwrap();
    assert!(
        world
            .store
            .put_typed(&mine, &big, None, NOW + 60)
            .unwrap()
            .evicted
    );
    for id in [dropped, expired, evicted] {
        let answer = world.store.read(&mine, &id, 0, 1, NOW + 60);
        assert_eq!(answer.unwrap_err(), Code::BrokerHandleNotFound);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn through_the_capability_every_miss_is_the_same_refusal() {
    let world = World::new();
    let org_a = scope(1, &world.state());
    let org_b = scope(2, &world.state());
    let cap = Handles::new(world.store.clone());
    let id = world.put(&owner(1, "p"), BODY);

    let stat = call(
        &cap,
        &org_a,
        "handle.stat",
        json!({ "handle": id, "project": "p" }),
    )
    .await;
    assert_eq!(stat.unwrap()["bytes"], BODY.len());

    // The org comes from the enrolment: an `org` in the body changes nothing.
    let forged = json!({ "handle": id, "project": "p", "org": OrgId::from_u128(1).to_string() });
    let misses = [
        call(&cap, &org_b, "handle.stat", forged.clone()).await,
        call(
            &cap,
            &org_b,
            "handle.read",
            json!({ "handle": id, "project": "p", "mode": "bytes" }),
        )
        .await,
        call(
            &cap,
            &org_a,
            "handle.read",
            json!({ "handle": id, "project": "q", "mode": "bytes" }),
        )
        .await,
        call(
            &cap,
            &org_a,
            "handle.search",
            json!({ "handle": id, "project": "q", "query": "1" }),
        )
        .await,
        call(
            &cap,
            &org_a,
            "handle.stat",
            json!({ "handle": "h_../../x", "project": "p" }),
        )
        .await,
        call(
            &cap,
            &org_a,
            "handle.stat",
            json!({ "handle": format!("h_{}", "z".repeat(26)), "project": "p" }),
        )
        .await,
    ];
    for miss in misses {
        assert_eq!(miss.unwrap_err(), not_found());
    }
    let foreign_drop = call(
        &cap,
        &org_b,
        "handle.drop",
        json!({ "handle": id, "project": "p" }),
    )
    .await;
    let unknown_drop = call(
        &cap,
        &org_a,
        "handle.drop",
        json!({ "handle": "h_x", "project": "p" }),
    )
    .await;
    assert_eq!(foreign_drop.unwrap(), unknown_drop.unwrap());
    let own_drop = call(
        &cap,
        &org_a,
        "handle.drop",
        json!({ "handle": id, "project": "p" }),
    )
    .await;
    assert_eq!(own_drop.unwrap()["dropped"], true);
}

#[test]
fn a_replayed_id_reaches_nothing_in_another_enrolment_store() {
    let one = World::new();
    let two = World::new();
    let id = one.put(&owner(1, "p"), BODY);
    // Same org, same project, same id: a different enrolment's store has no such handle.
    assert_eq!(
        two.store.read(&owner(1, "p"), &id, 0, 1, NOW).unwrap_err(),
        Code::BrokerHandleNotFound
    );
}

#[test]
fn the_sink_and_the_capability_of_one_enrolment_share_one_store() {
    let dir = tempfile::tempdir().unwrap();
    let scope = scope(7, dir.path());
    let first = bma_handles::store_for(&scope).unwrap();
    let second = bma_handles::store_for(&scope).unwrap();
    assert!(std::sync::Arc::ptr_eq(&first, &second));
    let other = support::scope(8, &dir.path().join("other"));
    assert!(!std::sync::Arc::ptr_eq(
        &first,
        &bma_handles::store_for(&other).unwrap()
    ));
}
