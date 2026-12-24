//! Each text a reader refuses: a request whose `secrets` break one rule.

use std::collections::BTreeMap;

use bma_canon::{MAX_FIELD_NAME, MAX_FIELD_VALUE, MAX_FIELDS, MAX_SECRETS};
use serde_json::{Value, json};

use super::{ITEM, form, posting};

/// The text of the tenant request with `member` in place of its `secrets`.
fn text_with(member: &str) -> String {
    let text = posting(form(1, &[("tenant", "acme")]))
        .canonical_text()
        .unwrap();
    let ours = format!("[{}]", entry("", ""));
    assert!(text.contains(&ours), "{text}");
    text.replace(&ours, member)
}

/// The tenant request's one entry with the member `name` replaced by `value`, JSON text.
fn entry(name: &str, value: &str) -> String {
    let own = |own: &str, text: String| if own == name { value.to_owned() } else { text };
    let fields = own("fields", r#"{"tenant":"acme"}"#.to_owned());
    let item = own("item", format!("\"{ITEM}\""));
    let role = own("use", "\"connection\"".to_owned());
    let version = own("version", "1".to_owned());
    format!(r#"{{"fields":{fields},"item":{item},"use":{role},"version":{version}}}"#)
}

fn member(name: &str, value: &str) -> String {
    text_with(&format!("[{}]", entry(name, value)))
}

/// A list of entries without fields, each `use`, item and one more member.
fn list(entries: &[(&str, &str)]) -> String {
    let each = entries
        .iter()
        .map(|(role, more)| format!(r#"{{{more}"item":"{ITEM}","use":"{role}","version":1}}"#));
    text_with(&format!("[{}]", each.collect::<Vec<_>>().join(",")))
}

pub fn refused() -> Vec<(&'static str, String)> {
    let one = |name: &str, value: Value| member("fields", &json!({ name: value }).to_string());
    let many: BTreeMap<String, &str> = (0..=MAX_FIELDS).map(|n| (format!("f{n}"), "x")).collect();
    vec![
        ("null", text_with("null")),
        ("an-object", text_with(&entry("", ""))),
        ("an-empty-array", text_with("[]")),
        ("an-entry-that-is-no-object", text_with("[1]")),
        ("an-empty-entry", text_with("[{}]")),
        (
            "too-many-secrets",
            list(&vec![("connection", ""); MAX_SECRETS + 1]),
        ),
        (
            "no-version",
            text_with(&format!(r#"[{{"item":"{ITEM}","use":"connection"}}]"#)),
        ),
        ("an-extra-key", list(&[("connection", r#""note":"x","#)])),
        (
            "no-use",
            text_with(&format!(r#"[{{"item":"{ITEM}","version":1}}]"#)),
        ),
        ("an-unknown-use", list(&[("fallback", "")])),
        ("a-variable-in-lower-case", list(&[("env:token", "")])),
        (
            "a-variable-that-starts-with-a-digit",
            list(&[("env:1A", "")]),
        ),
        ("a-variable-without-a-name", list(&[("env:", "")])),
        (
            "a-variable-too-long",
            list(&[(&format!("env:{}", "A".repeat(65)), "")]),
        ),
        (
            "a-use-twice",
            list(&[("connection", ""), ("connection", "")]),
        ),
        ("out-of-order", list(&[("proxy", ""), ("connection", "")])),
        (
            "variables-out-of-order",
            list(&[("env:B", ""), ("env:A", "")]),
        ),
        (
            "an-adapter-as-text",
            list(&[("connection", r#""adapter":"x","#)]),
        ),
        (
            "an-adapter-without-a-version",
            list(&[("connection", &format!(r#""adapter":{{"item":"{ITEM}"}},"#))]),
        ),
        (
            "an-adapter-with-version-zero",
            list(&[(
                "connection",
                &format!(r#""adapter":{{"item":"{ITEM}","version":0}},"#),
            )]),
        ),
        (
            "a-token-set-by-another-name",
            list(&[("connection", r#""token_set":"oauth-1","#)]),
        ),
        (
            "a-token-set-of-a-proxy",
            list(&[(
                "proxy",
                &format!(r#""token_set":"oauth-{}","#, "0a".repeat(20)),
            )]),
        ),
        ("fields-of-a-proxy", list(&[("proxy", r#""fields":{},"#)])),
        (
            "an-uppercase-item",
            member(
                "item",
                &format!("\"{}\"", ITEM.to_uppercase().replace('5', "A")),
            ),
        ),
        ("version-zero", member("version", "0")),
        ("a-fraction-of-a-version", member("version", "1.5")),
        ("a-version-as-text", member("version", "\"1\"")),
        ("a-version-too-large", member("version", "9007199254740992")),
        ("fields-null", member("fields", "null")),
        (
            "fields-as-pairs",
            member("fields", r#"[["tenant","acme"]]"#),
        ),
        (
            "too-many-fields",
            member("fields", &json!(many).to_string()),
        ),
        ("an-uppercase-name", one("Tenant", json!("acme"))),
        ("a-name-with-a-dash", one("tenant-id", json!("acme"))),
        ("a-name-that-starts-with-a-digit", one("1st", json!("acme"))),
        ("an-empty-name", one("", json!("acme"))),
        ("a-prototype-name", one("__proto__", json!("acme"))),
        (
            "a-name-too-long",
            one(&"n".repeat(MAX_FIELD_NAME + 1), json!("acme")),
        ),
        ("a-number", one("tenant", json!(7))),
        ("a-null-value", one("tenant", Value::Null)),
        ("a-nested-object", one("tenant", json!({ "id": "acme" }))),
        (
            "a-value-too-long",
            one("tenant", json!("a".repeat(MAX_FIELD_VALUE + 1))),
        ),
        (
            "a-value-too-long-in-bytes",
            one("tenant", json!("é".repeat(MAX_FIELD_VALUE / 2) + "a")),
        ),
        ("a-nul", one("tenant", json!("acme\0other"))),
        ("a-line-break", one("tenant", json!("acme\nother"))),
        ("a-delete-character", one("tenant", json!("acme\u{7f}"))),
        ("a-c1-control", one("tenant", json!("acme\u{85}"))),
        (
            "a-line-separator",
            one("tenant", json!("acme\u{2028}other")),
        ),
        (
            "a-reordering-mark",
            one("tenant", json!("acme\u{202e}other")),
        ),
        ("a-zero-width-space", one("tenant", json!("ac\u{200b}me"))),
        ("a-filler", one("tenant", json!("acme\u{3164}"))),
        ("a-variation-selector", one("tenant", json!("acme\u{fe0f}"))),
        ("an-em-space", one("tenant", json!("acme\u{2003}corp"))),
        ("a-blank-braille-cell", one("tenant", json!("acme\u{2800}"))),
        (
            "a-private-use-character",
            one("tenant", json!("acme\u{e000}")),
        ),
        (
            "a-lone-surrogate",
            member("fields", r#"{"tenant":"\ud83d"}"#),
        ),
        (
            "a-name-twice",
            member("fields", r#"{"tenant":"acme","tenant":"globex"}"#),
        ),
    ]
}
