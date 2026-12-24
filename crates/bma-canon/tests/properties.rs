//! Properties: two requests that differ in one field never share a hash, and canonical text is
//! a fixed point of read-then-canonicalize.

#![cfg(test)]

mod common;

use std::collections::BTreeMap;

use bma_canon::{
    CanonicalRequest, Json, SecretRole, SecretUse, canonicalize, is_unseen, parse_json_text,
};
use common::{context, post};
use proptest::prelude::*;

fn base() -> CanonicalRequest {
    post("https://api.example.com/v1/items", &[], b"{}")
}

fn uuid() -> impl Strategy<Value = String> {
    "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
}

fn plain_fields() -> impl Strategy<Value = BTreeMap<String, String>> {
    let shown = r"\PC{0,64}".prop_map(|text: String| text.replace(is_unseen, ""));
    prop::collection::btree_map("[a-z][a-z0-9_]{0,31}", shown, 0..=20)
}

/// One field of the base request changed to another valid value.
fn one_field_changed() -> impl Strategy<Value = CanonicalRequest> {
    prop_oneof![
        uuid().prop_map(|org| CanonicalRequest { org, ..base() }),
        uuid().prop_map(|project| CanonicalRequest { project, ..base() }),
        "builtin:[a-z][a-z0-9_-]{0,8}".prop_map(|connection| CanonicalRequest {
            connection,
            ..base()
        }),
        "[A-Z]{1,16}"
            .prop_filter("not POST, SQL or MCP", |m| !matches!(
                m.as_str(),
                "POST" | "SQL" | "MCP"
            ))
            .prop_map(|method| CanonicalRequest { method, ..base() }),
        "/[a-z0-9]{1,12}".prop_map(|path| CanonicalRequest {
            url: format!("https://api.example.com{path}"),
            ..base()
        }),
        "[0-9a-f]{64}".prop_map(|headers_sha256| CanonicalRequest {
            headers_sha256,
            ..base()
        }),
        "[0-9a-f]{64}".prop_map(|body_sha256| CanonicalRequest {
            body_sha256,
            ..base()
        }),
        uuid().prop_map(|id| CanonicalRequest {
            actor: format!("agent:{id}"),
            ..base()
        }),
        uuid().prop_map(|run| CanonicalRequest {
            run: Some(run),
            ..base()
        }),
        "[A-Za-z0-9_-]{21}[AQgw]".prop_map(|nonce| CanonicalRequest { nonce, ..base() }),
        (1u64..=9_007_199_254_740_991).prop_map(|exp| CanonicalRequest { exp, ..base() }),
        (uuid(), 1u64..=9_007_199_254_740_991, plain_fields()).prop_map(
            |(item, version, fields)| CanonicalRequest {
                secrets: vec![SecretUse {
                    fields: Some(fields),
                    ..SecretUse::new(SecretRole::Connection, item, version)
                }],
                ..base()
            }
        ),
    ]
}

fn json() -> impl Strategy<Value = Json> {
    let leaf = prop_oneof![
        Just(Json::Null),
        any::<bool>().prop_map(Json::Bool),
        any::<f64>()
            .prop_filter("finite", |n| n.is_finite())
            .prop_map(Json::Number),
        any::<String>().prop_map(Json::String),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Json::Array),
            prop::collection::btree_map(any::<String>(), inner, 0..6)
                .prop_map(|members| Json::Object(members.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn one_changed_field_never_shares_the_hash(changed in one_field_changed()) {
        prop_assume!(changed != base());
        prop_assert!(changed.validate().is_ok());
        prop_assert_ne!(changed.hash().unwrap(), base().hash().unwrap());
    }

    #[test]
    fn canonical_text_is_a_fixed_point(value in json()) {
        let first = canonicalize(&value, "value").unwrap();
        let again = canonicalize(&parse_json_text(&first, "value").unwrap(), "value").unwrap();
        prop_assert_eq!(first, again);
    }

    #[test]
    fn canonical_text_reads_back_as_the_same_request(changed in one_field_changed()) {
        let text = changed.canonical_text().unwrap();
        prop_assert_eq!(CanonicalRequest::from_json_text(&text).unwrap(), changed);
    }
}

#[test]
fn the_context_builds_a_request_with_no_run() {
    assert_eq!(base().run, None);
    assert_eq!(base().org, context().org);
}
