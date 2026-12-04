//! Inject rules are parsed strictly and a plan refuses anything ambiguous before a request is
//! touched: unknown fields and kinds, bad names, malformed templates, unknown variables, two rules
//! on one position, sealed-only slots given an `agent` field.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_broker::inject_plan::{Fields, InjectPlan, InjectRule, Template};
use bma_broker::totp::Algorithm;
use bma_broker::{Refusal, SecretBytes};
use bma_types::Code;

fn fields() -> Fields {
    let mut fields = Fields::new();
    fields
        .insert_sealed("token", SecretBytes::new(b"canary-sealed-token".to_vec()))
        .unwrap();
    fields
        .insert_sealed(
            "password",
            SecretBytes::new(b"canary-sealed-password".to_vec()),
        )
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

fn rules(json: &str) -> Result<Vec<InjectRule>, serde_json::Error> {
    serde_json::from_str(json)
}

fn build(json: &str) -> Result<(), Refusal> {
    let fields = fields();
    InjectPlan::build(&rules(json).unwrap(), &fields, 1_000_000).map(|_| ())
}

#[test]
fn every_kind_parses_and_totp_has_its_defaults() {
    let parsed = rules(
        r#"[
        {"kind":"header","name":"x-api-key","template":"{{token}}"},
        {"kind":"basic","username":"username","password":"password"},
        {"kind":"query","name":"key","template":"{{token}}"},
        {"kind":"path","segment":0,"template":"bot{{token}}"},
        {"kind":"json_body","pointer":"/auth/token","template":"{{token}}"},
        {"kind":"form_body","name":"secret","template":"{{token}}"},
        {"kind":"sql_login","username":"username","password":"password","database":"username"},
        {"kind":"sigv4","access_key_id":"username","secret_access_key":"password","region":"eu-west-1","service":"s3"},
        {"kind":"totp","seed":"seed"}
    ]"#,
    )
    .unwrap();
    assert_eq!(parsed.len(), 9);
    assert_eq!(
        parsed[8],
        InjectRule::Totp {
            seed: "seed".into(),
            into: "code".into(),
            digits: 6,
            period: 30,
            algorithm: Algorithm::Sha1,
        }
    );
    for rule in &parsed {
        rule.check().unwrap();
    }
}

#[test]
fn unknown_fields_kinds_and_missing_fields_do_not_parse() {
    for json in [
        r#"[{"kind":"header","name":"x","template":"t","prefix":"p"}]"#,
        r#"[{"kind":"cookie","name":"x","template":"t"}]"#,
        r#"[{"kind":"header","name":"x"}]"#,
        r#"[{"kind":"totp","seed":"seed","algorithm":"MD5"}]"#,
        r#"[{"kind":"path","segment":"first","template":"t"}]"#,
    ] {
        assert!(rules(json).is_err(), "{json}");
    }
}

#[test]
fn bad_names_pointers_and_literals_fail_the_check() {
    let bad = [
        r#"{"kind":"header","name":"cookie","template":"t"}"#,
        r#"{"kind":"header","name":"Host","template":"t"}"#,
        r#"{"kind":"header","name":"x-forwarded-for","template":"t"}"#,
        r#"{"kind":"header","name":"x api","template":"t"}"#,
        r#"{"kind":"query","name":"a&b","template":"t"}"#,
        r#"{"kind":"form_body","name":"","template":"t"}"#,
        r#"{"kind":"json_body","pointer":"","template":"t"}"#,
        r#"{"kind":"json_body","pointer":"auth","template":"t"}"#,
        r#"{"kind":"json_body","pointer":"/a~2","template":"t"}"#,
        r#"{"kind":"sigv4","access_key_id":"a","secret_access_key":"b","region":"EU","service":"s3"}"#,
        r#"{"kind":"totp","seed":"seed","digits":9}"#,
        r#"{"kind":"totp","seed":"seed","period":0}"#,
        r#"{"kind":"basic","username":"user-name","password":"password"}"#,
    ];
    for json in bad {
        let rule: InjectRule = serde_json::from_str(json).unwrap();
        assert_eq!(rule.check(), Err(Code::SecretFormatUnsupported), "{json}");
    }
    let authorization: InjectRule =
        serde_json::from_str(r#"{"kind":"header","name":"Authorization","template":"t"}"#).unwrap();
    authorization.check().unwrap();
}

#[test]
fn templates_are_literal_text_and_names_only() {
    assert!(Template::parse("Bearer {{token}}").is_ok());
    assert!(Template::parse("a { single } brace").is_ok());
    for bad in [
        "Bearer {{token",
        "Bearer token}}",
        "{{a{{b}}}}",
        "{{ token }}",
        "{{token|upper}}",
        "{{}}",
        "{{1token}}",
        "{{token.length}}",
    ] {
        assert_eq!(
            Template::parse(bad),
            Err(Code::SecretFormatUnsupported),
            "{bad}"
        );
    }
    assert!(Template::parse(&"x".repeat(1025)).is_err());
}

#[test]
fn an_unknown_variable_refuses_the_plan_with_the_rule_index_only() {
    let refusal = build(
        r#"[{"kind":"header","name":"x-a","template":"{{token}}"},
            {"kind":"header","name":"x-b","template":"{{api_secret}}"}]"#,
    )
    .unwrap_err();
    assert_eq!(refusal.code, Code::SecretFormatUnsupported);
    assert_eq!(refusal.meta, vec![("rule", "1".to_owned())]);
}

#[test]
fn two_rules_on_one_position_are_refused() {
    let cases = [
        r#"[{"kind":"header","name":"x-key","template":"{{token}}"},{"kind":"header","name":"X-Key","template":"{{token}}"}]"#,
        r#"[{"kind":"basic","username":"username","password":"password"},{"kind":"header","name":"authorization","template":"{{token}}"}]"#,
        r#"[{"kind":"sigv4","access_key_id":"username","secret_access_key":"password","region":"us-east-1","service":"s3"},{"kind":"header","name":"x-amz-date","template":"{{token}}"}]"#,
        r#"[{"kind":"json_body","pointer":"/auth","template":"{{token}}"},{"kind":"json_body","pointer":"/auth/token","template":"{{token}}"}]"#,
        r#"[{"kind":"query","name":"key","template":"{{token}}"},{"kind":"query","name":"key","template":"{{password}}"}]"#,
        r#"[{"kind":"path","segment":1,"template":"{{token}}"},{"kind":"path","segment":1,"template":"{{password}}"}]"#,
        r#"[{"kind":"sql_login","username":"username","password":"password","database":"username"},{"kind":"sql_login","username":"username","password":"password","database":"username"}]"#,
    ];
    for json in cases {
        let refusal = build(json).unwrap_err();
        assert_eq!(refusal.code, Code::SecretFormatUnsupported, "{json}");
        assert!(refusal.meta.iter().any(|(k, _)| *k == "position"), "{json}");
    }
    // A pointer that only shares a prefix of text is another member.
    build(
        r#"[{"kind":"json_body","pointer":"/auth","template":"{{token}}"},
            {"kind":"json_body","pointer":"/authority","template":"{{token}}"}]"#,
    )
    .unwrap();
}

#[test]
fn sealed_only_slots_refuse_an_agent_field() {
    for json in [
        r#"[{"kind":"basic","username":"username","password":"username"}]"#,
        r#"[{"kind":"sql_login","username":"username","password":"username","database":"username"}]"#,
        r#"[{"kind":"sigv4","access_key_id":"username","secret_access_key":"username","region":"us-east-1","service":"s3"}]"#,
        r#"[{"kind":"totp","seed":"username"},{"kind":"header","name":"x-otp","template":"{{code}}"}]"#,
        r#"[{"kind":"basic","username":"nobody","password":"password"}]"#,
    ] {
        assert_eq!(
            build(json).unwrap_err().code,
            Code::SecretFormatUnsupported,
            "{json}"
        );
    }
}

#[test]
fn a_totp_variable_must_be_read_and_must_not_shadow_a_field() {
    assert!(build(r#"[{"kind":"totp","seed":"seed"}]"#).is_err());
    assert!(
        build(r#"[{"kind":"totp","seed":"seed","into":"token"},{"kind":"header","name":"x-otp","template":"{{token}}"}]"#)
            .is_err()
    );
    build(r#"[{"kind":"totp","seed":"seed","into":"otp"},{"kind":"header","name":"x-otp","template":"{{otp}}"}]"#)
        .unwrap();
}

#[test]
fn a_bad_seed_and_a_colon_in_the_basic_user_name_are_refused() {
    let mut fields = Fields::new();
    fields
        .insert_sealed("seed", SecretBytes::new(b"not base32 at all!".to_vec()))
        .unwrap();
    fields
        .insert_sealed(
            "password",
            SecretBytes::new(b"canary-sealed-password".to_vec()),
        )
        .unwrap();
    fields.insert_agent("user", "ro:bot".into()).unwrap();
    let totp = rules(
        r#"[{"kind":"totp","seed":"seed"},{"kind":"header","name":"x-otp","template":"{{code}}"}]"#,
    )
    .unwrap();
    assert_eq!(
        InjectPlan::build(&totp, &fields, 0).unwrap_err().code,
        Code::SecretValueInvalid
    );
    let basic = rules(r#"[{"kind":"basic","username":"user","password":"password"}]"#).unwrap();
    assert_eq!(
        InjectPlan::build(&basic, &fields, 0).unwrap_err().code,
        Code::SecretFormatUnsupported
    );
}

#[test]
fn fields_refuse_a_bad_or_repeated_name_without_echoing_a_bad_one() {
    let mut fields = fields();
    let refusal = fields.insert_agent("token", "x".into()).unwrap_err();
    assert_eq!(refusal.meta, vec![("field", "token".to_owned())]);
    let refusal = fields.insert_agent("{{evil}}", "x".into()).unwrap_err();
    assert!(refusal.meta.is_empty());
    assert!(
        fields
            .insert_sealed("a-b", SecretBytes::new(b"value".to_vec()))
            .is_err()
    );
}
