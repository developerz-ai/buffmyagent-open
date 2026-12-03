//! Refusal paths are built only when a refusal is made: a wide and deep document is read,
//! checked and canonicalized in time linear in its size.

#![cfg(test)]

use std::time::{Duration, Instant};

use bma_canon::{canonicalize, mcp_arguments_bytes_of_text, parse_json_text};

/// 400 levels under 1000-character keys, then 100,000 numbers: about 600 KB. With a path
/// formatted per element this took 11 s in a debug build; built lazily it takes about 0.5 s.
fn wide_and_deep() -> String {
    let key = "k".repeat(1000);
    let numbers = vec!["1"; 100_000].join(",");
    let open = format!("{{\"{key}\":").repeat(400);
    format!("{open}[{numbers}]{}", "}".repeat(400))
}

#[test]
fn a_wide_and_deep_document_is_canonicalized_in_bounded_time() {
    let text = wide_and_deep();
    let started = Instant::now();
    let bytes = mcp_arguments_bytes_of_text(&text).unwrap();
    let parsed = parse_json_text(&text, "value").unwrap();
    let canonical = canonicalize(&parsed, "value").unwrap();
    let elapsed = started.elapsed();
    assert_eq!(bytes, text.as_bytes());
    assert_eq!(canonical, text);
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
}
