//! A connection's reference and the headers, URL and body of a `fetchFor` call, through
//! `placeholder_ref::take` (104/11, step 2).
//!
//! Input: newline-separated fields: the reference, the URL, the body, then `name: value` header
//! lines. Asserts: no panic. When a placeholder is found, its header carried exactly the
//! reference (bare or after `Bearer `), that header is gone, and the reference is nowhere in
//! what is left: the headers, the URL (raw or percent-decoded) or the body.

#![no_main]

use bma_exec::message::Connection;
use bma_exec::placeholder_ref::take;
use libfuzzer_sys::fuzz_target;
use serde_json::json;

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut lines = text.split('\n');
    let (Some(reference), Some(url), Some(body)) = (lines.next(), lines.next(), lines.next())
    else {
        return;
    };
    let mut headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    let before = headers.clone();
    let Ok(connection) = serde_json::from_value::<Connection>(json!({
        "id": "0192f0c0-3333-7000-8000-000000000003",
        "kind": "mcp_http",
        "hosts": ["mcp.example.com"],
        "secret": { "reference": reference, "item": "0192f0c0-7777-7000-8000-000000000001", "fallback": [] },
    })) else {
        return;
    };
    let Ok(found) = take(&connection, &mut headers, url, body.as_bytes()) else {
        return;
    };
    let reference = reference.as_bytes();
    for (_, value) in &headers {
        assert!(
            !contains(value.as_bytes(), reference),
            "a reference left in a header"
        );
    }
    assert!(!contains(url.as_bytes(), reference) && !contains(body.as_bytes(), reference));
    match found {
        Some(placeholder) => {
            assert_eq!(headers.len() + 1, before.len());
            let carried = before.iter().any(|(name, value)| {
                let value = value.trim();
                let bare = match value.split_once(' ') {
                    Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => {
                        rest.trim_start()
                    }
                    _ => value,
                };
                name.to_ascii_lowercase() == placeholder.header && bare.as_bytes() == reference
            });
            assert!(
                carried,
                "the placeholder header did not carry the reference"
            );
        }
        None => assert_eq!(headers, before),
    }
});
