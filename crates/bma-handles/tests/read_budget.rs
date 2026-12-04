#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A `handle.read` reply fits one frame whatever the bytes are: lines and values are budgeted by
//! the JSON they become (control characters escape to six bytes, bytes that are not UTF-8 to a
//! three-byte replacement), and a page always moves forward.

mod support;

use bma_handles::Handles;
use bma_proto::size::INLINE_MAX_BYTES;
use serde_json::{Value, json};
use support::{World, call, owner, scope};

const PROJECT: &str = "p";

async fn read(world: &World, id: &str, args: Value) -> serde_json::Map<String, Value> {
    let cap = Handles::new(world.store.clone());
    let mut body = json!({ "handle": id, "project": PROJECT });
    body.as_object_mut()
        .unwrap()
        .extend(args.as_object().unwrap().clone());
    let answer = call(&cap, &scope(1, &world.state()), "handle.read", body)
        .await
        .unwrap();
    let size = serde_json::to_string(&answer).unwrap().len();
    assert!(size <= INLINE_MAX_BYTES, "a reply of {size} bytes");
    answer
}

#[tokio::test(flavor = "multi_thread")]
async fn escaped_lines_and_a_long_escaped_line_fit_the_frame_and_page_on() {
    let world = World::new();
    // 60 lines of 4 KiB control bytes, then one of 300 KiB of bytes that are not UTF-8.
    let mut body = Vec::new();
    for _ in 0..60 {
        body.extend(std::iter::repeat_n(1u8, 4096));
        body.push(b'\n');
    }
    body.extend(std::iter::repeat_n(0xffu8, 300 * 1024));
    body.push(b'\n');
    let id = world.put(&owner(1, PROJECT), &body);
    let mut start = 0u64;
    let mut pages = 0;
    while start < 60 {
        let page = read(&world, &id, json!({ "mode": "lines", "start": start })).await;
        let got = page["lines"].as_array().unwrap().len() as u64;
        assert!(got > 0, "a page moves on");
        start = page["next"]["start"].as_u64().unwrap();
        pages += 1;
    }
    assert!(pages > 1, "escaped lines are counted as escaped");
    let long = read(&world, &id, json!({ "mode": "lines", "start": 60 })).await;
    assert_eq!(long["partial"], true);
    let mut offset = long["next"]["offset"].as_u64().unwrap();
    assert!(offset > 0);
    while let Some(next) = read(&world, &id, json!({ "mode": "bytes", "offset": offset }))
        .await
        .get("next")
    {
        let after = next["offset"].as_u64().unwrap();
        assert!(after > offset);
        offset = after;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_value_of_control_characters_comes_back_partial_within_the_frame() {
    let world = World::new();
    let text: String = std::iter::repeat_n('\u{1}', 100 * 1024).collect();
    let doc = json!({ "t": text });
    let id = world.put(&owner(1, PROJECT), doc.to_string().as_bytes());
    let answer = read(&world, &id, json!({ "mode": "pointer", "pointer": "/t" })).await;
    assert_eq!(answer["partial"], true);
    let list = json!({ "l": vec![text.clone(), text] });
    let id = world.put(&owner(1, PROJECT), list.to_string().as_bytes());
    let answer = read(
        &world,
        &id,
        json!({ "mode": "pointer", "pointer": "/l", "offset": 0, "count": 2 }),
    )
    .await;
    assert_eq!(answer["partial"], true);
}
