//! What a sealed form may cost: reading a large body for placeholders grows with its size, and
//! what the rules render is bounded before it is built. Both run on an async worker that no
//! deadline interrupts.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use bma_broker::inject_plan::{Fields, InjectPlan, InjectRule, RequestBody, RequestParts};
use bma_broker::placeholder::check_placeholders;
use bma_broker::{BoundUrl, SecretBytes};
use bma_types::Code;
use http::Method;
use zeroize::Zeroizing;

const MIB: usize = 1024 * 1024;
/// Far above what a linear pass needs on a busy machine, far below what a pass that copies the
/// way to every string needs.
const PATIENCE: Duration = Duration::from_secs(15);

fn sealed(value: &[u8]) -> Fields {
    let mut fields = Fields::new();
    fields
        .insert_sealed("key", SecretBytes::new(value.to_vec()))
        .unwrap();
    fields
}

fn rules(json: &str) -> Vec<InjectRule> {
    serde_json::from_str(json).unwrap()
}

fn json_parts(body: String) -> RequestParts {
    RequestParts::new(
        Method::POST,
        &BoundUrl::parse("https://api.example.com/v1").unwrap(),
        Vec::new(),
        Some(RequestBody {
            content_type: "application/json".to_owned(),
            bytes: Zeroizing::new(body.into_bytes()),
        }),
    )
}

#[test]
fn many_strings_under_a_long_name_are_read_in_one_pass() {
    // 4 MiB: a name of 1 MiB, and 786,432 strings below it.
    let strings = vec![r#""a""#; 3 * MIB / 4].join(",");
    let body = format!(r#"{{"{}":[{strings}]}}"#, "n".repeat(MIB));
    let rules = rules(r#"[{"kind":"json_body","pointer":"/key","template":"{{key}}"}]"#);
    let fields = sealed(b"made-up-sealed-words");
    let mut parts = json_parts(body);
    let started = Instant::now();
    check_placeholders(&parts, &rules, &fields).unwrap();
    let plan = InjectPlan::build(&rules, &fields, 0).unwrap();
    plan.apply(&mut parts).unwrap();
    assert!(started.elapsed() < PATIENCE, "{:?}", started.elapsed());
    let written = &parts.body().unwrap().bytes;
    assert!(written.ends_with(br#"],"key":"made-up-sealed-words"}"#));
}

#[test]
fn a_template_that_repeats_a_large_field_is_refused_before_it_is_built() {
    let started = Instant::now();
    let repeated = "{{key}}".repeat(146);
    let one = format!(r#"[{{"kind":"header","name":"x-a","template":"{repeated}"}}]"#);
    let many: Vec<String> = (0..32)
        .map(|n| format!(r#"{{"kind":"header","name":"x-{n}","template":"{{{{key}}}} {n}"}}"#))
        .collect();
    let many = format!("[{}]", many.join(","));
    for (rule, json, value) in [
        ("0", one.as_str(), 16 * 1024),
        ("8", many.as_str(), 16 * 1024),
    ] {
        let fields = sealed(&vec![b'k'; value]);
        let refusal = InjectPlan::build(&rules(json), &fields, 0).unwrap_err();
        assert_eq!(refusal.code, Code::SecretFormatUnsupported);
        assert!(
            refusal.meta.contains(&("rule", rule.to_owned())),
            "{refusal:?}"
        );
    }
    assert!(started.elapsed() < PATIENCE, "{:?}", started.elapsed());
}

#[test]
fn the_largest_field_in_one_header_still_builds() {
    let rules = rules(r#"[{"kind":"header","name":"authorization","template":"Bearer {{key}}"}]"#);
    let fields = sealed(&vec![b'k'; 64 * 1024]);
    let plan = InjectPlan::build(&rules, &fields, 0).unwrap();
    assert!(plan.needles().is_ok());
}

#[test]
fn fields_too_large_to_scrub_together_are_refused() {
    let mut fields = sealed(&vec![b'k'; 64 * 1024]);
    for name in ["b", "c"] {
        let value = vec![name.as_bytes()[0]; 64 * 1024];
        fields.insert_sealed(name, SecretBytes::new(value)).unwrap();
    }
    let rules = rules(r#"[{"kind":"header","name":"x-a","template":"{{key}}"}]"#);
    let refusal = InjectPlan::build(&rules, &fields, 0).unwrap_err();
    assert_eq!(refusal.code, Code::SecretValueInvalid);
}
