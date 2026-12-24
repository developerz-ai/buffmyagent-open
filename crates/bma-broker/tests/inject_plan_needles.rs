//! Response scanning covers every sealed field of the item, each long line of a multi-line one,
//! the rendered values, the `basic` pair and three TOTP codes; and no type of the plan prints a
//! value.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_broker::inject_plan::{Fields, InjectPlan, InjectRule, RequestParts};
use bma_broker::totp::{self, Algorithm, Params};
use bma_broker::{BoundUrl, SecretBytes};
use bma_types::Code;
use http::Method;

const NOW: u64 = 1_234_567_890;
const SEED: &[u8] = b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// A multi-line secret of plain words: two long lines and one short one.
fn multiline() -> String {
    [
        "first-line-of-the-key-file",
        "tiny",
        "second-line-of-the-key-file",
    ]
    .join("\r\n")
}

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
            "unused",
            SecretBytes::new(b"canary-never-injected".to_vec()),
        )
        .unwrap();
    fields
        .insert_sealed("key_file", SecretBytes::new(multiline().into_bytes()))
        .unwrap();
    fields
        .insert_sealed("seed", SecretBytes::new(SEED.to_vec()))
        .unwrap();
    fields.insert_agent("username", "robot".into()).unwrap();
    fields
}

fn rules() -> Vec<InjectRule> {
    serde_json::from_str(
        r#"[{"kind":"basic","username":"username","password":"password"},
            {"kind":"totp","seed":"seed"},
            {"kind":"header","name":"x-otp","template":"otp-{{code}}"}]"#,
    )
    .unwrap()
}

#[test]
fn every_sealed_field_and_derived_form_is_a_needle() {
    let fields = fields();
    let rules = rules();
    let plan = InjectPlan::build(&rules, &fields, NOW).unwrap();
    let (needles, warnings) = plan.needles().unwrap();
    assert!(warnings.is_empty());

    let key = totp::decode_seed(SEED).unwrap();
    let params = Params {
        digits: 6,
        period: 30,
        algorithm: Algorithm::Sha1,
    };
    let codes = totp::codes_around(&key, NOW, params).unwrap();
    let pair = STANDARD.encode("robot:canary-sealed-password");
    let echoes = [
        "canary-sealed-password".to_owned(),
        "canary-never-injected".to_owned(),
        multiline(),
        "first-line-of-the-key-file".to_owned(),
        "second-line-of-the-key-file".to_owned(),
        hex::encode("canary-sealed-password"),
        pair,
        codes[0].to_string(),
        codes[1].to_string(),
        codes[2].to_string(),
    ];
    for echo in &echoes {
        let (out, count) = needles.scrub(format!("before {echo} after").as_bytes());
        assert!(count >= 1, "not scrubbed: {echo}");
        assert!(
            !String::from_utf8_lossy(&out).contains(echo.as_str()),
            "{echo}"
        );
    }
    // A line under 16 bytes is not a needle on its own: false matches would be everywhere.
    let (_, count) = needles.scrub(b"a tiny word");
    assert_eq!(count, 0);
}

#[test]
fn a_sealed_value_too_short_to_scrub_is_refused() {
    let mut fields = Fields::new();
    fields
        .insert_sealed("pin", SecretBytes::new(b"123".to_vec()))
        .unwrap();
    let rules: Vec<InjectRule> =
        serde_json::from_str(r#"[{"kind":"header","name":"x-pin","template":"{{pin}}"}]"#).unwrap();
    let plan = InjectPlan::build(&rules, &fields, NOW).unwrap();
    assert_eq!(
        plan.needles().err().map(|r| r.code),
        Some(Code::SecretValueInvalid)
    );
}

#[test]
fn no_type_of_the_plan_prints_a_value() {
    let fields = fields();
    let rules = rules();
    let plan = InjectPlan::build(&rules, &fields, NOW).unwrap();
    let mut parts = RequestParts::new(
        Method::GET,
        &BoundUrl::parse("https://api.example.com/canary-path?q=canary-query").unwrap(),
        vec![("x-agent".into(), "canary-header".into())],
        None,
    );
    plan.apply(&mut parts).unwrap();
    let printed = format!(
        "{fields:?} {plan:?} {parts:?} {:?}",
        plan.sql_login().is_some()
    );
    for value in [
        "canary-sealed-password",
        "canary-never-injected",
        "first-line",
        "robot",
        "canary-path",
        "canary-query",
        "canary-header",
        "Basic",
        std::str::from_utf8(SEED).unwrap(),
    ] {
        assert!(!printed.contains(value), "{value} in {printed}");
    }
    assert!(printed.contains("password") && printed.contains("header:authorization"));
}
