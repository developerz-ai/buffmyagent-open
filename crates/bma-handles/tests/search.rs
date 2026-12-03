#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! `handle.search`: literal and bounded patterns, the 50-match page with `next`, the time cap,
//! and patterns built to be slow.

mod support;

use std::time::{Duration, Instant};

use bma_handles::{Handles, Settings};
use bma_types::Code;
use serde_json::{Value, json};
use support::{World, call, owner, scope};

async fn search(
    world: &World,
    id: &str,
    args: Value,
) -> Result<serde_json::Map<String, Value>, bma_capability::Refusal> {
    let cap = Handles::new(world.store.clone());
    let mut body = json!({ "handle": id, "project": "p" });
    body.as_object_mut()
        .unwrap()
        .extend(args.as_object().unwrap().clone());
    call(&cap, &scope(1, &world.state()), "handle.search", body).await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_51st_match_is_not_returned_and_next_resumes_at_it() {
    let world = World::new();
    let body: String = (0..120).map(|n| format!("row {n} needle\n")).collect();
    let id = world.put(&owner(1, "p"), body.as_bytes());
    let first = search(&world, &id, json!({ "query": "needle" }))
        .await
        .unwrap();
    let matches = first["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 50);
    assert_eq!(
        matches[0],
        json!({ "line": 0, "column": 6, "context": "row 0 needle" })
    );
    assert_eq!(first["cut"], "max");
    let next = first["next"].clone();
    assert_eq!(next["line"], 50);
    let second = search(&world, &id, json!({ "query": "needle", "next": next }))
        .await
        .unwrap();
    assert_eq!(second["matches"][0]["line"], 50);
    let third = search(
        &world,
        &id,
        json!({ "query": "needle", "next": second["next"] }),
    )
    .await
    .unwrap();
    assert_eq!(third["matches"].as_array().unwrap().len(), 20);
    assert!(third.get("next").is_none());
    assert_eq!(third["flags"], json!(["untrusted_content"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn matches_on_one_line_resume_by_column_and_patterns_work() {
    let world = World::new();
    let id = world.put(&owner(1, "p"), "a1 a2 a3 a4\nb22 é33\n".as_bytes());
    let two = search(&world, &id, json!({ "query": "a", "max": 2 }))
        .await
        .unwrap();
    assert_eq!(two["next"], json!({ "line": 0, "at": 0, "column": 6 }));
    let rest = search(&world, &id, json!({ "query": "a", "next": two["next"] }))
        .await
        .unwrap();
    assert_eq!(rest["matches"].as_array().unwrap().len(), 2);
    let digits = search(&world, &id, json!({ "query": "[0-9]{2}", "pattern": true }))
        .await
        .unwrap();
    let found: Vec<_> = digits["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["column"].clone())
        .collect();
    assert_eq!(found, [json!(1), json!(6)]);
    let accent = search(&world, &id, json!({ "query": "é3" })).await.unwrap();
    assert_eq!(accent["matches"][0]["line"], 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_queries_are_not_echoed() {
    let world = World::new();
    let id = world.put(&owner(1, "p"), b"aaa\n");
    let long = "q".repeat(257);
    for (query, pattern) in [
        (long.as_str(), false),
        ("", false),
        ("(a)\\1", true),
        ("(?=a)", true),
        ("a{100000}", true),
    ] {
        let refused = search(&world, &id, json!({ "query": query, "pattern": pattern }))
            .await
            .unwrap_err();
        assert_eq!(refused.code, Code::BrokerRequestInvalid, "{query}");
        assert!(!refused.cause.unwrap_or_default().contains(query) || query.is_empty());
    }
    let refused = search(&world, &id, json!({ "query": "a", "max": 51 }))
        .await
        .unwrap_err();
    assert_eq!(refused.code, Code::BrokerRequestInvalid);
}

#[tokio::test(flavor = "multi_thread")]
async fn pathological_patterns_return_within_the_time_cap() {
    let world = World::new();
    // 4 MiB of `a` with no `b`: catastrophic for a backtracking engine.
    let mut body = vec![b'a'; 4 * 1024 * 1024];
    body.extend_from_slice(b"\n");
    let id = world.put(&owner(1, "p"), &body);
    let alternation = (0..85)
        .map(|n| format!("a{n}"))
        .collect::<Vec<_>>()
        .join("|");
    let bomb = format!(
        "({})*b",
        alternation[..250.min(alternation.len())].trim_end_matches('|')
    );
    for pattern in [
        "(a+)+$",
        "(a|aa)+b",
        "(a*)*b",
        "(?:a?){30}a{30}b",
        bomb.as_str(),
    ] {
        let started = Instant::now();
        let answer = search(&world, &id, json!({ "query": pattern, "pattern": true })).await;
        let took = started.elapsed();
        assert!(
            took < Duration::from_secs(5) + Duration::from_millis(500),
            "{pattern}: {took:?}"
        );
        if let Ok(answer) = answer {
            assert!(answer["matches"].as_array().unwrap().len() <= 50);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_deadline_stops_a_scan_and_next_resumes_it() {
    let settings = Settings::default().with_search_cap(Duration::from_millis(1));
    let world = World::with(settings);
    let body: String = (0..400_000).map(|n| format!("line {n}\n")).collect();
    let id = world.put(&owner(1, "p"), body.as_bytes());
    let started = Instant::now();
    let answer = search(&world, &id, json!({ "query": "zzz-never" }))
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(answer["cut"], "time");
    assert!(answer["next"]["at"].as_u64().unwrap() < body.len() as u64);
}
