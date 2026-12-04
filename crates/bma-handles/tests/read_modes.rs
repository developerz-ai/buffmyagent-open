#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! `handle.read` and `handle.stat`, through the capability. The spec case is a 200 MiB JSON array
//! read by pointer under 2 s and 64 MiB: full size under `#[ignore]` (run it in release), and a
//! scaled copy in the default run.

mod support;

use std::time::{Duration, Instant};

use bma_handles::{Handles, Settings};
use bma_types::Code;
use serde_json::{Value, json};
use support::{NOW, World, call, owner, scope};

const PROJECT: &str = "p";

async fn read(
    world: &World,
    id: &str,
    args: Value,
) -> Result<serde_json::Map<String, Value>, bma_capability::Refusal> {
    let cap = Handles::new(world.store.clone());
    let mut body = json!({ "handle": id, "project": PROJECT });
    body.as_object_mut()
        .unwrap()
        .extend(args.as_object().unwrap().clone());
    call(&cap, &scope(1, &world.state()), "handle.read", body).await
}

#[tokio::test(flavor = "multi_thread")]
async fn bytes_lines_and_rows_answer_their_ranges_with_next() {
    use base64::Engine;
    let world = World::new();
    let lines: String = (0..20_000).map(|n| format!("{{\"n\":{n}}}\n")).collect();
    let id = world.put(&owner(1, PROJECT), lines.as_bytes());

    let answer = read(
        &world,
        &id,
        json!({ "mode": "bytes", "offset": 8, "len": 9 }),
    )
    .await
    .unwrap();
    let data = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(answer["data_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(data, b"{\"n\":1}\n{");
    assert_eq!(answer["next"], json!({ "mode": "bytes", "offset": 17 }));
    assert_eq!(answer["flags"], json!(["untrusted_content"]));
    let capped = read(
        &world,
        &id,
        json!({ "mode": "bytes", "offset": 0, "len": 10_000_000 }),
    )
    .await
    .unwrap();
    assert_eq!(capped["next"]["offset"], 128 * 1024);
    let past = read(
        &world,
        &id,
        json!({ "mode": "bytes", "offset": 99_999_999 }),
    )
    .await
    .unwrap();
    assert_eq!(past["data_b64"], "");
    assert!(past.get("next").is_none());

    // Line 15000 is past several chunks and samples.
    let some = read(
        &world,
        &id,
        json!({ "mode": "lines", "start": 15_000, "count": 3 }),
    )
    .await
    .unwrap();
    assert_eq!(
        some["lines"],
        json!(["{\"n\":15000}", "{\"n\":15001}", "{\"n\":15002}"])
    );
    assert_eq!(some["next"], json!({ "mode": "lines", "start": 15_003 }));
    let last = read(&world, &id, json!({ "mode": "lines", "start": 19_999 }))
        .await
        .unwrap();
    assert_eq!(last["lines"], json!(["{\"n\":19999}"]));
    assert!(last.get("next").is_none());
    let rows = read(
        &world,
        &id,
        json!({ "mode": "rows", "start": 7, "count": 2 }),
    )
    .await
    .unwrap();
    assert_eq!(rows["rows"], json!([{ "n": 7 }, { "n": 8 }]));
    let many = read(&world, &id, json!({ "mode": "lines", "count": 10_000 }))
        .await
        .unwrap();
    let returned = many["lines"].as_array().unwrap().len();
    assert!(
        returned < 20_000 && many["next"]["start"] == returned,
        "128 KiB per call"
    );
    let bad = read(&world, &id, json!({ "mode": "lines", "count": 0 }))
        .await
        .unwrap_err();
    assert_eq!(bad.code, Code::BrokerRequestInvalid);
    let bad = read(&world, &id, json!({ "mode": "sideways" }))
        .await
        .unwrap_err();
    assert_eq!(bad.code, Code::BrokerRequestInvalid);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_line_over_128_kib_comes_back_partial_never_cut_silently() {
    let world = World::new();
    let mut body = vec![b'a'; 300 * 1024];
    body.extend_from_slice(b"\nshort\n");
    let id = world.put(&owner(1, PROJECT), &body);
    let answer = read(&world, &id, json!({ "mode": "lines" })).await.unwrap();
    assert_eq!(answer["partial"], true);
    // As much as fits the 128 KiB of the reply, the two quotes of its JSON string included.
    assert_eq!(answer["text"].as_str().unwrap().len(), 128 * 1024 - 2);
    assert_eq!(
        answer["next"],
        json!({ "mode": "bytes", "offset": 128 * 1024 - 2 })
    );
    let second = read(&world, &id, json!({ "mode": "lines", "start": 1 }))
        .await
        .unwrap();
    assert_eq!(second["lines"], json!(["short"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn pointer_reads_values_keys_and_array_slices() {
    let world = World::new();
    let doc = json!({
        "a/b": { "c~d": [10, 20, { "deep": "yes" }] },
        "list": (0..500).collect::<Vec<_>>(),
        "text": "x".repeat(200 * 1024),
        "s": "with \"quotes\" and ] } brackets",
    });
    let id = world.put(&owner(1, PROJECT), doc.to_string().as_bytes());
    let value = |p: &str| json!({ "mode": "pointer", "pointer": p });
    assert_eq!(
        read(&world, &id, value("/a~1b/c~0d/2/deep")).await.unwrap()["value"],
        "yes"
    );
    assert_eq!(
        read(&world, &id, value("/s")).await.unwrap()["value"],
        doc["s"]
    );
    assert_eq!(
        read(&world, &id, value("/list/499")).await.unwrap()["value"],
        499
    );
    let slice = read(
        &world,
        &id,
        json!({ "mode": "pointer", "pointer": "/list", "offset": 100, "count": 3 }),
    )
    .await
    .unwrap();
    assert_eq!(slice["value"], json!([100, 101, 102]));
    assert_eq!(
        slice["next"],
        json!({ "mode": "pointer", "pointer": "/list", "offset": 103 })
    );
    let tail = read(
        &world,
        &id,
        json!({ "mode": "pointer", "pointer": "/list", "offset": 498, "count": 5 }),
    )
    .await
    .unwrap();
    assert_eq!(tail["value"], json!([498, 499]));
    assert!(tail.get("next").is_none());
    let big = read(&world, &id, value("/text")).await.unwrap();
    assert_eq!(big["partial"], true);
    for missing in ["/nope", "/list/500", "/list/01", "/s/0", "no-slash"] {
        let refused = read(&world, &id, value(missing)).await.unwrap_err();
        assert_eq!(refused.code, Code::BrokerRequestInvalid, "{missing}");
        assert!(
            refused
                .cause
                .as_deref()
                .is_some_and(|cause| !cause.contains(missing))
        );
    }
    let text = world.put(&owner(1, PROJECT), b"not json at all");
    assert_eq!(
        read(&world, &text, value("/a")).await.unwrap_err().code,
        Code::BrokerRequestInvalid
    );
}

/// A JSON array of at least `bytes`, written through the streaming writer: the fixture never
/// holds the body in memory. Item `n` is `{"id":n,...}`.
fn big_array(world: &World, bytes: usize) -> (String, u64) {
    let owner = owner(1, PROJECT);
    let mut writer = world
        .store
        .writer(&owner, Some("application/json"))
        .unwrap();
    let pad = "x".repeat(80);
    let (mut written, mut items, mut piece) = (0usize, 0u64, String::with_capacity(70_000));
    piece.push('[');
    while written + piece.len() < bytes {
        if items > 0 {
            piece.push(',');
        }
        piece.push_str(&format!(
            "{{\"id\":{items},\"name\":\"item-{items:07}\",\"pad\":\"{pad}\"}}"
        ));
        items += 1;
        if piece.len() >= 64 * 1024 {
            writer.write(piece.as_bytes()).unwrap();
            written += piece.len();
            piece.clear();
        }
    }
    piece.push(']');
    writer.write(piece.as_bytes()).unwrap();
    (writer.finish(None, NOW).unwrap().id, items)
}

async fn pointer_case(bytes: usize, item: u64) {
    let world = World::with(Settings::new(86_400, 1024 * 1024 * 1024, 256 * 1024 * 1024).unwrap());
    let (id, items) = big_array(&world, bytes);
    assert!(items > item, "the fixture holds item {item}");
    let started = Instant::now();
    let one = read(
        &world,
        &id,
        json!({ "mode": "pointer", "pointer": format!("/{item}") }),
    )
    .await
    .unwrap();
    let some = read(
        &world,
        &id,
        json!({ "mode": "pointer", "pointer": "", "offset": item, "count": 2 }),
    )
    .await
    .unwrap();
    let took = started.elapsed();
    assert_eq!(one["value"]["id"], item);
    assert_eq!(some["value"][1]["id"], item + 1);
    assert!(took < Duration::from_secs(2), "pointer reads took {took:?}");
    eprintln!("pointer case: {bytes} bytes, {items} items, two reads in {took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn pointer_finds_a_late_item_of_a_large_array_without_loading_it() {
    pointer_case(16 * 1024 * 1024, 120_000).await;
}

/// `cargo test --release -p bma-handles --test read_modes -- --ignored --exact full_size_pointer`
#[tokio::test(flavor = "multi_thread")]
#[ignore = "200 MiB: run in release"]
async fn full_size_pointer() {
    pointer_case(200 * 1024 * 1024, 1_500_000).await;
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let peak = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
        let kib: u64 = peak.split_whitespace().nth(1).unwrap().parse().unwrap();
        eprintln!("peak resident memory of the whole test: {kib} KiB");
        assert!(kib < 64 * 1024, "peak {kib} KiB");
    }
}
