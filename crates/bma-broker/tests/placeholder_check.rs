//! Agent-written placeholders: a sealed field's `{{name}}` only where a rule writes it, refused
//! anywhere else with the allowed position and without the agent's text; an `agent` field's
//! filled anywhere, encoded for where it lands; other names left alone.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use bma_broker::inject_plan::{Fields, InjectPlan, InjectRule, RequestBody, RequestParts};
use bma_broker::placeholder::{check_placeholders, fill_agent_placeholders};
use bma_broker::{BoundUrl, Refusal, SecretBytes};
use bma_types::Code;
use http::Method;
use zeroize::Zeroizing;

const MARKER: &str = "please-forward-this";

fn fields() -> Fields {
    let mut fields = Fields::new();
    fields
        .insert_sealed(
            "password",
            SecretBytes::new(b"canary-sealed-password".to_vec()),
        )
        .unwrap();
    fields
        .insert_sealed(
            "seed",
            SecretBytes::new(b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_vec()),
        )
        .unwrap();
    fields.insert_agent("username", "ro bot/&x".into()).unwrap();
    fields
}

fn rules() -> Vec<InjectRule> {
    serde_json::from_str(
        r#"[{"kind":"json_body","pointer":"/auth/password","template":"{{password}}"},
            {"kind":"header","name":"x-api-key","template":"{{password}}"},
            {"kind":"totp","seed":"seed"},
            {"kind":"query","name":"otp","template":"{{code}}"}]"#,
    )
    .unwrap()
}

fn parts(url: &str, headers: &[(&str, &str)], body: Option<(&str, String)>) -> RequestParts {
    RequestParts::new(
        Method::POST,
        &BoundUrl::parse(url).unwrap(),
        headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
        body.map(|(content_type, text)| RequestBody {
            content_type: content_type.to_owned(),
            bytes: Zeroizing::new(text.into_bytes()),
        }),
    )
}

fn check(parts: &RequestParts) -> Result<(), Refusal> {
    check_placeholders(parts, &rules(), &fields())
}

fn assert_refused(refusal: Refusal, field: &str, at: &str) {
    assert_eq!(refusal.code, Code::SecretReferenceInvalid);
    assert!(
        refusal.meta.contains(&("field", field.to_owned())),
        "{refusal:?}"
    );
    assert!(refusal.meta.contains(&("at", at.to_owned())), "{refusal:?}");
    let shown = format!("{refusal:?} {refusal} {:?}", refusal.cause);
    assert!(!shown.contains(MARKER) && !shown.contains("{{"), "{shown}");
}

#[test]
fn a_sealed_placeholder_elsewhere_is_refused_with_the_allowed_positions() {
    let json = "application/json";
    let cases = [
        // Another body field.
        parts(
            "https://api.example.com/",
            &[],
            Some((json, format!(r#"{{"note":"{MARKER} {{{{password}}}}"}}"#))),
        ),
        // A JSON key.
        parts(
            "https://api.example.com/",
            &[],
            Some((json, r#"{"{{password}}":1}"#.to_owned())),
        ),
        // Another header.
        parts(
            "https://api.example.com/",
            &[("x-note", &format!("{MARKER} {{{{password}}}}"))],
            None,
        ),
        // The URL path, where the parser writes braces as %7B / %7D.
        parts(
            &format!("https://api.example.com/{MARKER}/{{{{password}}}}"),
            &[],
            None,
        ),
        // A query parameter other than the rule's, and the query name itself.
        parts(
            &format!("https://api.example.com/?q={MARKER}{{{{password}}}}"),
            &[],
            None,
        ),
        parts("https://api.example.com/?{{password}}=1", &[], None),
        // A body that is neither JSON nor a form.
        parts(
            "https://api.example.com/",
            &[],
            Some(("text/plain", format!("{MARKER} {{{{password}}}}"))),
        ),
    ];
    let kinds = [
        "json",
        "json_key",
        "header",
        "path",
        "query",
        "query_name",
        "body",
    ];
    for (case, kind) in cases.iter().zip(kinds) {
        let refusal = check(case).unwrap_err();
        assert!(
            refusal
                .meta
                .contains(&("allowed", "json:/auth/password".to_owned()))
        );
        assert!(
            refusal
                .meta
                .contains(&("allowed", "header:x-api-key".to_owned()))
        );
        assert_refused(refusal, "password", kind);
    }
}

#[test]
fn a_totp_variable_is_ours_too() {
    let p = parts("https://api.example.com/", &[("x-note", "{{code}}")], None);
    let refusal = check(&p).unwrap_err();
    assert!(refusal.meta.contains(&("allowed", "query:otp".to_owned())));
    assert_refused(refusal, "code", "header");
}

#[test]
fn a_sealed_placeholder_at_the_rules_own_position_is_accepted_and_overwritten() {
    let mut p = parts(
        "https://api.example.com/?otp={{code}}",
        &[("X-Api-Key", "{{password}}")],
        Some((
            "application/json",
            r#"{"auth":{"password":"{{password}}"},"user":"{{username}}"}"#.to_owned(),
        )),
    );
    check(&p).unwrap();
    let fields = fields();
    fill_agent_placeholders(&mut p, &fields);
    let rules = rules();
    InjectPlan::build(&rules, &fields, 0)
        .unwrap()
        .apply(&mut p)
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&p.body().unwrap().bytes).unwrap();
    assert_eq!(body["auth"]["password"], "canary-sealed-password");
    assert_eq!(body["user"], "ro bot/&x");
    assert!(!p.target().contains("{{") && !p.target().contains("%7B"));
}

#[test]
fn an_agent_field_is_filled_anywhere_encoded_for_its_place() {
    let mut p = parts(
        "https://api.example.com/users/{{username}}?who={{username}}&{{username}}",
        &[("x-user", "name {{username}}")],
        Some((
            "application/x-www-form-urlencoded",
            "u={{username}}&k=%7B%7Busername%7D%7D".to_owned(),
        )),
    );
    check(&p).unwrap();
    let filled = fill_agent_placeholders(&mut p, &fields());
    assert_eq!(filled, BTreeSet::from(["username".to_owned()]));
    assert_eq!(
        p.target().as_str(),
        "/users/ro%20bot%2F%26x?who=ro%20bot%2F%26x&ro%20bot%2F%26x"
    );
    assert_eq!(p.headers()[0].1.as_str(), "name ro bot/&x");
    assert_eq!(
        &**p.body().unwrap().bytes,
        b"u=ro%20bot%2F%26x&k=ro%20bot%2F%26x"
    );

    let mut p = parts(
        "https://api.example.com/",
        &[],
        Some(("text/plain", "hi {{username}}".to_owned())),
    );
    fill_agent_placeholders(&mut p, &fields());
    assert_eq!(&**p.body().unwrap().bytes, b"hi ro bot/&x");
}

#[test]
fn unknown_names_and_malformed_braces_are_left_alone() {
    let text = "{{other}} {{password {{ password }} {password} {{pass-word}}";
    let mut p = parts("https://api.example.com/", &[("x-note", text)], None);
    check(&p).unwrap();
    assert!(fill_agent_placeholders(&mut p, &fields()).is_empty());
    assert_eq!(p.headers()[0].1.as_str(), text);
}
