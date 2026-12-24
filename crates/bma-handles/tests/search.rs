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

#[tokio::test(flavor = "multi_thread")]
async fn a_next_from_the_frame_never_overflows_and_one_past_the_body_is_refused() {
    let world = World::new();
    let id = world.put(&owner(1, "p"), b"a\nb\na\n");
    // The largest line and column: counted on, saturating, never a panic.
    let max = u64::MAX;
    let next = json!({ "line": max, "at": 0, "column": max });
    let answer = search(&world, &id, json!({ "query": "a", "next": next }))
        .await
        .unwrap();
    assert_eq!(answer["matches"][0]["line"], max);
    for next in [
        json!({ "line": 0, "at": 99, "column": 0 }),
        json!({ "line": 0, "at": 2, "column": 0, "from": 1 }),
        json!({ "line": 0, "at": 0, "column": 0, "from": max }),
    ] {
        let refused = search(&world, &id, json!({ "query": "a", "next": next }))
            .await
            .unwrap_err();
        assert_eq!(refused.code, Code::BrokerRequestInvalid);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_line_stopped_by_the_clock_is_resumed_where_it_stopped() {
    let settings = Settings::default().with_search_cap(Duration::from_millis(5));
    let world = World::with(settings);
    // One 6 MiB line, searched in 1 MiB pieces: each call stops inside it.
    let mut body = vec![b'x'; 6 * 1024 * 1024];
    body.extend_from_slice(b"needle\n");
    let id = world.put(&owner(1, "p"), &body);
    let mut next: Option<Value> = None;
    let mut last = 0;
    for _ in 0..200 {
        let mut args = json!({ "query": "needle" });
        if let Some(next) = &next {
            args["next"] = next.clone();
        }
        let answer = search(&world, &id, args).await.unwrap();
        if let Some(found) = answer["matches"].as_array().filter(|m| !m.is_empty()) {
            assert_eq!(found[0]["column"], 6 * 1024 * 1024);
            return;
        }
        let resume = answer["next"].clone();
        assert_eq!(resume["at"], 0, "the same line");
        // Every call moves forward inside the line.
        let from = resume["from"].as_u64().unwrap_or(0);
        assert!(from > last, "no progress: {from} after {last}");
        last = from;
        next = Some(resume);
    }
    panic!("the search never reached the end of the line");
}

/// Every column `args` finds on line 0, over as many calls as it takes.
async fn columns(world: &World, id: &str, args: Value) -> Vec<u64> {
    let mut found = Vec::new();
    let mut args = args;
    loop {
        let answer = search(world, id, args.clone()).await.unwrap();
        for m in answer["matches"].as_array().unwrap() {
            assert_eq!(m["line"], 0);
            found.push(m["column"].as_u64().unwrap());
        }
        let Some(next) = answer.get("next") else {
            return found;
        };
        args["next"] = next.clone();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_match_across_two_pieces_of_a_long_line_is_found_once() {
    const PIECE: usize = 1024 * 1024;
    // Stopped by the clock too: where a call stops is a boundary like any other.
    for cap in [Duration::from_secs(5), Duration::from_millis(2)] {
        let world = World::with(Settings::default().with_search_cap(cap));
        let mut body = vec![b'x'; PIECE + 64 * 1024];
        let at = [0, PIECE - 4100, PIECE - 3, PIECE + 60_000];
        for start in at {
            body[start..start + 6].copy_from_slice(b"needle");
        }
        let id = world.put(&owner(1, "p"), &body);
        let expected: Vec<u64> = at.iter().map(|&n| n as u64).collect();
        for args in [
            json!({ "query": "needle" }),
            json!({ "query": "ne+dle", "pattern": true }),
            json!({ "query": "needle", "max": 1 }),
        ] {
            assert_eq!(
                columns(&world, &id, args.clone()).await,
                expected,
                "{args} {cap:?}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn matches_that_touch_across_two_pieces_never_overlap() {
    let world = World::new();
    // Three bytes a match: the cut between two pieces falls inside one.
    let mut body = vec![b'x'; 1024 * 1024 + 60];
    let from = 1024 * 1024 - 4096 - 31;
    body[from..from + 90].fill(b'a');
    let id = world.put(&owner(1, "p"), &body);
    let expected: Vec<u64> = (0..30).map(|n| (from + 3 * n) as u64).collect();
    assert_eq!(
        columns(&world, &id, json!({ "query": "aaa" })).await,
        expected
    );
}
