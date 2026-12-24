//! JSON and form body rules: one value set in the body the agent sent, encoded for the body,
//! and a body that cannot take it refused.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_broker::inject_plan::{Fields, InjectPlan, InjectRule, RequestBody, RequestParts};
use bma_broker::{BoundUrl, Refusal, SecretBytes};
use bma_types::Code;
use http::Method;
use zeroize::Zeroizing;

const TOKEN: &str = "canary-sealed-token";
const NOW: u64 = 1_111_111_109;

fn fields(odd: &str) -> Fields {
    let mut fields = Fields::new();
    fields
        .insert_sealed("token", SecretBytes::new(TOKEN.as_bytes().to_vec()))
        .unwrap();
    fields
        .insert_sealed("odd", SecretBytes::new(odd.as_bytes().to_vec()))
        .unwrap();
    // "1234567890" twice, in base32.
    fields
        .insert_sealed(
            "seed",
            SecretBytes::new(b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_vec()),
        )
        .unwrap();
    fields.insert_agent("username", "robot".into()).unwrap();
    fields
}

fn parts(url: &str, headers: &[(&str, &str)], body: Option<(&str, &str)>) -> RequestParts {
    RequestParts::new(
        Method::POST,
        &BoundUrl::parse(url).unwrap(),
        headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
        body.map(|(content_type, bytes)| RequestBody {
            content_type: content_type.to_owned(),
            bytes: Zeroizing::new(bytes.as_bytes().to_vec()),
        }),
    )
}

fn run(rules: &str, odd: &str, parts: &mut RequestParts) -> Result<(), Refusal> {
    let rules: Vec<InjectRule> = serde_json::from_str(rules).unwrap();
    let fields = fields(odd);
    let plan = InjectPlan::build(&rules, &fields, NOW)?;
    plan.apply(parts)
}

fn body(parts: &RequestParts) -> String {
    String::from_utf8(parts.body().unwrap().bytes.to_vec()).unwrap()
}

const AWKWARD: &str = "a&b=c/d%e f?g#hé";

#[test]
fn json_rule_sets_one_string_with_json_escaping() {
    let odd = "quote\" back\\ line\n end";
    let mut p = parts(
        "https://api.example.com/",
        &[],
        Some((
            "application/json",
            r#"{"auth":{"token":"{{token}}"},"n":1}"#,
        )),
    );
    run(
        r#"[{"kind":"json_body","pointer":"/auth/token","template":"{{odd}}"}]"#,
        odd,
        &mut p,
    )
    .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&body(&p)).unwrap();
    assert_eq!(doc["auth"]["token"], odd);
    assert_eq!(doc["n"], 1);

    // A new member of an existing object, an array element, an escaped pointer.
    let mut p = parts(
        "https://api.example.com/",
        &[],
        Some((
            "application/vnd.api+json; charset=utf-8",
            r#"{"list":["a","b"],"a/b":{}}"#,
        )),
    );
    run(
        r#"[{"kind":"json_body","pointer":"/list/1","template":"{{token}}"},
            {"kind":"json_body","pointer":"/a~1b/key","template":"{{token}}"}]"#,
        "x",
        &mut p,
    )
    .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&body(&p)).unwrap();
    assert_eq!(doc["list"][1], TOKEN);
    assert_eq!(doc["a/b"]["key"], TOKEN);
}

#[test]
fn json_rule_refuses_a_missing_parent_a_scalar_parent_and_a_body_that_is_not_json() {
    let rule = r#"[{"kind":"json_body","pointer":"/auth/token","template":"{{token}}"}]"#;
    for (content_type, text) in [
        ("application/json", r#"{"other":1}"#),
        ("application/json", r#"{"auth":"text"}"#),
        ("application/json", r#"{"auth":[]}"#),
        ("application/json", "not json"),
        ("text/plain", r#"{"auth":{}}"#),
    ] {
        let mut p = parts("https://api.example.com/", &[], Some((content_type, text)));
        let refusal = run(rule, "x", &mut p).unwrap_err();
        assert_eq!(refusal.code, Code::BrokerRequestInvalid, "{text}");
        assert_eq!(
            refusal.meta,
            vec![("position", "json:/auth/token".to_owned())]
        );
    }
    let mut p = parts("https://api.example.com/", &[], None);
    assert_eq!(
        run(rule, "x", &mut p).unwrap_err().code,
        Code::BrokerRequestInvalid
    );
}

#[test]
fn form_rule_replaces_or_appends_one_encoded_field() {
    let form = "application/x-www-form-urlencoded";
    let mut p = parts(
        "https://api.example.com/",
        &[],
        Some((form, "a=1&secret=mine&b=2&secret=x")),
    );
    run(
        r#"[{"kind":"form_body","name":"secret","template":"{{odd}}"}]"#,
        AWKWARD,
        &mut p,
    )
    .unwrap();
    assert_eq!(
        body(&p),
        "a=1&secret=a%26b%3Dc%2Fd%25e%20f%3Fg%23h%C3%A9&b=2"
    );
    let mut p = parts("https://api.example.com/", &[], Some((form, "a=1")));
    run(
        r#"[{"kind":"form_body","name":"secret","template":"{{token}}"}]"#,
        "x",
        &mut p,
    )
    .unwrap();
    assert_eq!(body(&p), format!("a=1&secret={TOKEN}"));
}

#[test]
fn a_json_rule_changes_only_the_bytes_of_its_own_value() {
    let rules = r#"[{"kind":"json_body","pointer":"/auth/token","template":"{{token}}"},
        {"kind":"json_body","pointer":"/auth/kind","template":"key"},
        {"kind":"json_body","pointer":"/new","template":"{{odd}}"}]"#;
    // A number no double holds, a repeated name beside the rule's way, white space, an escape.
    let sent = "{ \"id\" : 100000000000000000001,\t\"a\":1, \"a\" : 1.50,\n \"auth\": { \"token\" : [1, {\"x\":\"}\"}] } , \"e\":\"\\u00e9\\\"\" }\n";
    let expected = format!(
        "{{ \"id\" : 100000000000000000001,\t\"a\":1, \"a\" : 1.50,\n \"auth\": {{ \"token\" : \"{TOKEN}\" ,\"kind\":\"key\"}} , \"e\":\"\\u00e9\\\"\" ,\"new\":\"q\\\"\"}}\n"
    );
    let mut p = parts(
        "https://api.example.com/",
        &[],
        Some(("application/json", sent)),
    );
    run(rules, "q\"", &mut p).unwrap();
    assert_eq!(body(&p), expected);
    // Members added to an empty object.
    let mut p = parts(
        "https://api.example.com/",
        &[],
        Some(("application/json", r#"{"auth":{}}"#)),
    );
    run(rules, "x", &mut p).unwrap();
    assert_eq!(
        body(&p),
        format!(r#"{{"auth":{{"token":"{TOKEN}","kind":"key"}},"new":"x"}}"#)
    );
}

#[test]
fn a_repeated_name_on_a_rules_way_is_refused() {
    // Servers disagree on which of the two counts, so a value would stand beside another.
    let rule = r#"[{"kind":"json_body","pointer":"/auth/token","template":"{{token}}"}]"#;
    for text in [
        r#"{"auth":{"token":1,"token":2}}"#,
        r#"{"auth":{"token":1,"tok\u0065n":2}}"#,
        r#"{"auth":{},"auth":{"token":1}}"#,
    ] {
        let mut p = parts(
            "https://api.example.com/",
            &[],
            Some(("application/json", text)),
        );
        let refusal = run(rule, "x", &mut p).unwrap_err();
        assert_eq!(refusal.code, Code::BrokerRequestInvalid, "{text}");
    }
}
