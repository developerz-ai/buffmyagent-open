#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! `handle.stat`: bytes, content type, lines, times and the JSON shape, never a value.

mod support;

use bma_handles::Handles;
use serde_json::{Value, json};
use support::{NOW, World, call, owner, scope};

const PROJECT: &str = "p";

#[tokio::test(flavor = "multi_thread")]
async fn stat_names_the_shape_never_a_value() {
    let world = World::new();
    let cap = Handles::new(world.store.clone());
    let org = scope(1, &world.state());
    let object = world.put(
        &owner(1, PROJECT),
        br#"{"alpha": "VALUE-ONE", "beta": [1, 2], "gamma": {"x": "VALUE-TWO"}}"#,
    );
    let array = world.put(&owner(1, PROJECT), b"[1, {\"k\": [2, 3]}, \"VALUE\"]\n");
    let stat = call(
        &cap,
        &org,
        "handle.stat",
        json!({ "handle": object, "project": PROJECT }),
    )
    .await
    .unwrap();
    assert_eq!(
        stat["json"],
        json!({ "type": "object", "keys": ["alpha", "beta", "gamma"], "truncated": false })
    );
    assert_eq!(stat["content_type"], "application/json");
    assert_eq!(stat["kind"], "local");
    assert_eq!(stat["created"], NOW);
    assert_eq!(stat["expires"], NOW + 24 * 60 * 60);
    assert_eq!(stat["flags"], json!(["untrusted_content"]));
    assert!(!Value::Object(stat).to_string().contains("VALUE"));
    let stat = call(
        &cap,
        &org,
        "handle.stat",
        json!({ "handle": array, "project": PROJECT }),
    )
    .await
    .unwrap();
    assert_eq!(stat["json"], json!({ "type": "array", "length": 3 }));
    assert_eq!(stat["lines"], 1);
}
