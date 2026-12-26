//! The builders: SQL and MCP requests, and the refusals a builder adds.

#![cfg(test)]

mod common;

use bma_canon::{
    CanonicalRequest, Json, RemovedTable, RequestContext, SqlParam, SqlRemoves, SqlType,
    http_request, mcp_request, sql_request,
};
use bma_types::Code;
use common::{context, post};

const EMPTY_LIST: &str = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945";

/// What may go is part of what a person agrees to. A request that names nothing keeps its hash.
#[test]
fn what_may_go_with_a_statement_is_in_its_hash() {
    let table = |table: &str, how: &str| RemovedTable {
        schema: "public".to_owned(),
        table: table.to_owned(),
        how: how.to_owned(),
    };
    let tables = [table("orders", "dropped"), table("items", "deleted")];
    let removes = |tables: &[RemovedTable], unseen| {
        Some(SqlRemoves {
            tables: tables.iter().cloned().collect(),
            unseen,
        })
    };
    for (removes, body) in [
        (None, r#"{"params":[],"sql":"select 1"}"#),
        (
            removes(&tables, false),
            r#"{"params":[],"removes":{"tables":[{"how":"deleted","schema":"public","table":"items"},{"how":"dropped","schema":"public","table":"orders"}]},"sql":"select 1"}"#,
        ),
        (
            removes(&[], true),
            r#"{"params":[],"removes":{"unseen":"all"},"sql":"select 1"}"#,
        ),
        (
            removes(&tables[1..], true),
            r#"{"params":[],"removes":{"tables":[{"how":"deleted","schema":"public","table":"items"}],"unseen":"all"},"sql":"select 1"}"#,
        ),
    ] {
        assert_eq!(
            bma_canon::sql_body_sha256("select 1", &[], removes.as_ref()).unwrap(),
            bma_canon::Sha256Hex::of(body.as_bytes()),
            "{body}"
        );
    }
}

#[test]
fn a_sql_request_hashes_no_headers_and_the_typed_body() {
    let params = [
        SqlParam {
            t: SqlType::Int8,
            v: Some("42".to_owned()),
        },
        SqlParam {
            t: SqlType::Text,
            v: None,
        },
    ];
    let url = "postgres://db.example.com:5432/app";
    let request = sql_request(&context(), url, "select $1, $2", &params, None).unwrap();
    assert_eq!(
        (request.method.as_str(), request.headers_sha256.as_str()),
        ("SQL", EMPTY_LIST)
    );
    let body = r#"{"params":[{"t":"int8","v":"42"},{"t":"text","v":null}],"sql":"select $1, $2"}"#;
    assert_eq!(
        request.body_sha256,
        bma_canon::Sha256Hex::of(body.as_bytes()).into_string()
    );

    let fault = sql_request(
        &context(),
        "postgres://db.example.com/app",
        "select 1",
        &[],
        None,
    )
    .unwrap_err();
    assert_eq!((fault.field(), fault.reason()), ("url", "port is missing"));
}

#[test]
fn an_mcp_request_carries_the_bytes_it_hashed() {
    let arguments = Json::Object(vec![
        ("title".to_owned(), Json::String("Fix login".to_owned())),
        ("estimate".to_owned(), Json::Number(3.0)),
    ]);
    let call = mcp_request(
        &context(),
        "mcp+https://mcp.example.com/mcp#create_issue",
        &arguments,
    )
    .unwrap();
    assert_eq!(
        call.arguments,
        br#"{"estimate":3,"title":"Fix login"}"#.to_vec()
    );
    assert_eq!(
        call.request.body_sha256,
        bma_canon::Sha256Hex::of(&call.arguments).into_string()
    );
    assert_eq!(call.request.method, "MCP");

    let big = Json::Object(vec![(
        "n".to_owned(),
        Json::Number(9_007_199_254_740_992.0),
    )]);
    let fault = mcp_request(&context(), "mcp+https://mcp.example.com/mcp#t", &big).unwrap_err();
    assert_eq!(
        (fault.field(), fault.reason()),
        ("arguments.n", "number is out of the safe range")
    );
}

#[test]
fn the_http_builder_refuses_what_it_does_not_build() {
    let fault = http_request(
        &context(),
        "SQL",
        "postgres://db.example.com:5432/app",
        &[],
        b"",
    )
    .unwrap_err();
    assert_eq!(fault.field(), "method");
    assert_eq!(fault.code(), Code::CanonicalInvalid);
    let fault = http_request(
        &context(),
        "GET",
        "https://api.example.com/",
        &[("x y", "1")],
        b"",
    )
    .unwrap_err();
    assert_eq!(
        (fault.field(), fault.reason()),
        ("headers", "header name is not a token")
    );
}

#[test]
fn a_context_field_that_breaks_a_rule_is_refused_by_name_without_its_value() {
    let bad = RequestContext {
        exp: 9_007_199_254_740_992,
        ..context()
    };
    let fault = http_request(&bad, "GET", "https://api.example.com/", &[], b"").unwrap_err();
    assert_eq!(fault.field(), "exp");
    let secretish = RequestContext {
        actor: "user:hunter2".to_owned(),
        ..context()
    };
    let fault = http_request(&secretish, "GET", "https://api.example.com/", &[], b"").unwrap_err();
    assert_eq!(fault.to_string(), "actor: not user:<uuid> or agent:<uuid>");
    assert!(!format!("{fault:?}").contains("hunter2"));
}

#[test]
fn a_hand_built_request_is_validated_before_it_is_hashed() {
    let request = post("https://api.example.com/", &[], b"");
    let tampered = CanonicalRequest {
        v: 2,
        ..request.clone()
    };
    assert_eq!(tampered.hash().unwrap_err().field(), "v");
    let hash = request.hash().unwrap();
    assert_eq!(hash, request.hash().unwrap());
    assert_eq!(hash.as_bytes().len(), 32);
    assert_eq!(hash.to_hex(), hash.to_string());
}

#[test]
fn a_jsonb_value_is_checked_for_range_before_lone_surrogates() {
    // The reference's order: `b` is out of range before `a`'s lone surrogate is met.
    let jsonb = SqlParam {
        t: SqlType::Jsonb,
        v: Some(r#"{"a":"\ud800","b":1e400}"#.to_owned()),
    };
    let fault = bma_canon::sql_body_sha256("select $1", &[jsonb], None).unwrap_err();
    assert_eq!(
        (fault.field(), fault.reason()),
        ("params[0].b", "number is out of the safe range")
    );
    let lone = SqlParam {
        t: SqlType::Jsonb,
        v: Some(r#"{"a":"\ud800","b":1}"#.to_owned()),
    };
    let fault = bma_canon::sql_body_sha256("select $1", &[lone], None).unwrap_err();
    assert_eq!(
        (fault.field(), fault.reason()),
        ("params[0].a", "lone surrogate")
    );
}

#[test]
fn canonicalize_into_appends_to_the_callers_buffer() {
    let mut out = String::with_capacity(64);
    let value = Json::Object(vec![
        ("b".to_owned(), Json::Null),
        ("a".to_owned(), Json::Bool(true)),
    ]);
    bma_canon::canonicalize_into(&value, "value", &mut out).unwrap();
    assert_eq!(out, r#"{"a":true,"b":null}"#);
    assert_eq!(bma_canon::canonicalize(&value, "value").unwrap(), out);
}
