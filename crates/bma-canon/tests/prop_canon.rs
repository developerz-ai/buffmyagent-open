//! Properties of the canonical request built from an HTTP call (104/18): a change to any signed
//! input changes the hash, the canonical text is stable through a read, and the order headers
//! were supplied in never changes the hash.

#![cfg(test)]

#[allow(dead_code)]
mod common;

use bma_canon::{CanonicalRequest, RequestContext, http_request};
use common::context;
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;

/// One HTTP call: method, URL, headers (distinct names, none excluded), body.
#[derive(Clone, Debug, PartialEq)]
struct Call {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn header_name() -> impl Strategy<Value = String> {
    "x-[a-z0-9]{1,8}|accept|content-type|if-match|idempotency-key"
}

/// A value with no space or tab at either end: the hash trims those, so they are not signed.
fn header_value() -> impl Strategy<Value = String> {
    "[!-~]([ !-~]{0,14}[!-~])?"
}

fn call() -> impl Strategy<Value = Call> {
    let method = prop::sample::select(vec!["GET", "POST", "PUT", "PATCH", "DELETE"]);
    let url = (
        "(/[a-z0-9]{1,8}){1,3}",
        prop::option::of("[a-z]{1,4}=[a-z0-9]{0,6}"),
    )
        .prop_map(|(path, query)| match query {
            Some(query) => format!("https://api.example.com{path}?{query}"),
            None => format!("https://api.example.com{path}"),
        });
    let headers = prop::collection::btree_map(header_name(), header_value(), 0..5)
        .prop_map(|map| map.into_iter().collect());
    let body = prop::collection::vec(any::<u8>(), 0..64);
    (method, url, headers, body).prop_map(|(method, url, headers, body)| Call {
        method: method.to_owned(),
        url,
        headers,
        body,
    })
}

fn build(context: &RequestContext, call: &Call) -> CanonicalRequest {
    let headers: Vec<(&str, &str)> = call
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    http_request(context, &call.method, &call.url, &headers, &call.body).unwrap()
}

/// The call with one signed input changed.
fn one_changed(call: Call) -> impl Strategy<Value = Call> {
    let c = call.clone();
    let method = prop::sample::select(vec!["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"])
        .prop_map(move |m| Call {
            method: m.to_owned(),
            ..c.clone()
        });
    let c = call.clone();
    let url = "/[a-z0-9]{1,8}".prop_map(move |p| Call {
        url: format!("{}{p}", c.url.split('?').next().unwrap_or_default()),
        ..c.clone()
    });
    let c = call.clone();
    let added =
        (header_name(), header_value()).prop_filter_map("a new name", move |(name, value)| {
            let mut changed = c.clone();
            (!changed.headers.iter().any(|(n, _)| *n == name)).then(|| {
                changed.headers.push((name, value));
                changed
            })
        });
    let c = call.clone();
    let value = (any::<prop::sample::Index>(), header_value()).prop_map(move |(at, value)| {
        let mut changed = c.clone();
        if !changed.headers.is_empty() {
            let at = at.index(changed.headers.len());
            changed.headers[at].1 = value;
        }
        changed
    });
    let c = call;
    let body = (any::<prop::sample::Index>(), any::<u8>()).prop_map(move |(at, byte)| {
        let mut changed = c.clone();
        if changed.body.is_empty() {
            changed.body.push(byte);
        } else {
            let at = at.index(changed.body.len());
            changed.body[at] ^= byte | 1;
        }
        changed
    });
    prop_oneof![method, url, added, value, body]
}

proptest! {
    // Failing seeds are kept beside this file and replayed first (cargo runs a test in its
    // package's directory).
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct("tests/prop_canon.proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_canon_a_changed_signed_input_changes_the_hash(
        (base, changed) in call().prop_flat_map(|base| (Just(base.clone()), one_changed(base)))
    ) {
        prop_assume!(changed != base);
        let context = context();
        prop_assert_ne!(build(&context, &base).hash().unwrap(), build(&context, &changed).hash().unwrap());
    }

    #[test]
    fn prop_canon_a_changed_context_field_changes_the_hash(base in call(), exp in 1u64..=9_007_199_254_740_991, run in "[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}") {
        let context = context();
        let hash = build(&context, &base).hash().unwrap();
        prop_assume!(exp != context.exp);
        let later = RequestContext { exp, ..context.clone() };
        let in_run = RequestContext { run: Some(run), ..context.clone() };
        prop_assert_ne!(&hash, &build(&later, &base).hash().unwrap());
        prop_assert_ne!(&hash, &build(&in_run, &base).hash().unwrap());
    }

    #[test]
    fn prop_canon_serialize_parse_serialize_is_stable(base in call()) {
        let request = build(&context(), &base);
        let text = request.canonical_text().unwrap();
        let read = CanonicalRequest::from_json_text(&text).unwrap();
        prop_assert_eq!(&read, &request);
        prop_assert_eq!(read.canonical_text().unwrap(), text);
    }

    #[test]
    fn prop_canon_header_order_never_changes_the_hash(
        (base, order) in call().prop_flat_map(|c| { let n = c.headers.len(); (Just(c), Just((0..n).collect::<Vec<_>>()).prop_shuffle()) })
    ) {
        let shuffled = Call { headers: order.iter().map(|&i| base.headers[i].clone()).collect(), ..base.clone() };
        let context = context();
        prop_assert_eq!(build(&context, &base).hash().unwrap(), build(&context, &shuffled).hash().unwrap());
    }
}
