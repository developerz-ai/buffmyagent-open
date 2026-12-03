//! The bearer: the next token is accepted during a rotation, and a wrong one is refused in
//! constant time whatever its length.

// Test helpers outside `#[test]` functions panic on a broken fixture, as the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::{Duration, Instant};

use common::*;
use http::StatusCode;
use serde_json::json;

#[tokio::test]
async fn the_next_token_is_accepted_during_a_rotation() {
    let (_, router, _) = lone();
    let body = json!({ "dialect": "postgres", "sql": "SELECT 1" }).to_string();
    let (status, _) = call(&router, post("/v1/classify/sql", Some(NEXT), body)).await;
    assert_eq!(status, StatusCode::OK);
}

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

#[tokio::test]
async fn a_wrong_bearer_takes_as_long_whatever_its_length() {
    let (_, router, _) = lone();
    let same_length: String = "x".repeat(TOKEN.len());
    let near: String = format!("{}y", &TOKEN[..TOKEN.len() - 1]);
    let (mut long, mut short, mut close) = (Vec::new(), Vec::new(), Vec::new());
    for round in 0..1000 {
        for (token, samples) in [
            (same_length.as_str(), &mut long),
            ("x", &mut short),
            (near.as_str(), &mut close),
        ] {
            let request = post("/v1/classify/sql", Some(token), "{}");
            let started = Instant::now();
            let (status, _) = call(&router, request).await;
            samples.push(started.elapsed());
            assert_eq!(status, StatusCode::UNAUTHORIZED, "round {round}");
        }
    }
    let (long, short, close) = (median(long), median(short), median(close));
    // `AppTokens` compares fixed-size digests in constant time, so the medians differ only by
    // scheduling noise. The bound is generous so a busy CI runner does not fail it: it catches a
    // gross leak (a length check that answers early, a lookup that costs per byte), not
    // nanoseconds, which no in-process timing can see reliably.
    for (name, other) in [("short", short), ("one byte off", close)] {
        let (low, high) = (long.min(other), long.max(other));
        assert!(
            high <= low * 2 + Duration::from_micros(100),
            "median {long:?} for a wrong token of the right length, {other:?} for {name}"
        );
    }
}
