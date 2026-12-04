//! Each rule kind writes exactly the bytes its position needs, encoded for that position, and
//! refuses a value that cannot go there instead of rewriting it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_broker::inject_plan::{
    FieldValue, Fields, InjectPlan, InjectRule, RequestBody, RequestParts,
};
use bma_broker::totp::{self, Algorithm, Params};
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

fn header<'a>(parts: &'a RequestParts, name: &str) -> Vec<&'a str> {
    parts
        .headers()
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

const AWKWARD: &str = "a&b=c/d%e f?g#hé";

#[test]
fn header_rule_writes_the_template_and_replaces_the_agents_copy() {
    let mut p = parts(
        "https://api.example.com/v1",
        &[("X-Api-Key", "mine"), ("accept", "a")],
        None,
    );
    run(
        r#"[{"kind":"header","name":"X-Api-Key","template":"Key {{token}} for {{username}}"}]"#,
        "unused",
        &mut p,
    )
    .unwrap();
    assert_eq!(
        header(&p, "x-api-key"),
        vec![format!("Key {TOKEN} for robot").as_str()]
    );
    assert_eq!(header(&p, "accept"), vec!["a"]);
}

#[test]
fn basic_rule_writes_the_encoded_pair() {
    let mut p = parts("https://api.example.com/", &[], None);
    let rules = r#"[{"kind":"basic","username":"username","password":"odd"}]"#;
    run(rules, AWKWARD, &mut p).unwrap();
    let pair = STANDARD.encode(format!("robot:{AWKWARD}"));
    assert_eq!(
        header(&p, "authorization"),
        vec![format!("Basic {pair}").as_str()]
    );
}

#[test]
fn query_rule_percent_encodes_and_replaces_only_its_own_name() {
    let mut p = parts(
        "https://api.example.com/v1?a=1&key=mine&b=2&key=again",
        &[],
        None,
    );
    run(
        r#"[{"kind":"query","name":"key","template":"{{odd}}"}]"#,
        AWKWARD,
        &mut p,
    )
    .unwrap();
    assert_eq!(
        p.target().as_str(),
        "/v1?a=1&key=a%26b%3Dc%2Fd%25e%20f%3Fg%23h%C3%A9&b=2"
    );
    let mut p = parts("https://api.example.com/v1", &[], None);
    run(
        r#"[{"kind":"query","name":"key","template":"{{token}}"}]"#,
        "x",
        &mut p,
    )
    .unwrap();
    assert_eq!(p.target().as_str(), format!("/v1?key={TOKEN}"));
}

#[test]
fn path_rule_encodes_every_separator_and_refuses_dot_segments() {
    let mut p = parts("https://api.example.com/botX/sendMessage", &[], None);
    run(
        r#"[{"kind":"path","segment":0,"template":"bot{{odd}}"}]"#,
        AWKWARD,
        &mut p,
    )
    .unwrap();
    assert_eq!(
        p.target().as_str(),
        "/bota%26b%3Dc%2Fd%25e%20f%3Fg%23h%C3%A9/sendMessage"
    );
    for dots in [".", ".."] {
        let mut p = parts("https://api.example.com/x/y", &[], None);
        let refusal = run(
            r#"[{"kind":"path","segment":1,"template":"{{odd}}"}]"#,
            dots,
            &mut p,
        )
        .unwrap_err();
        assert_eq!(refusal.code, Code::SecretFormatUnsupported);
        assert_eq!(refusal.meta, vec![("position", "path:1".to_owned())]);
    }
    let mut p = parts("https://api.example.com/x", &[], None);
    let refusal = run(
        r#"[{"kind":"path","segment":3,"template":"{{token}}"}]"#,
        "x",
        &mut p,
    )
    .unwrap_err();
    assert_eq!(refusal.code, Code::BrokerRequestInvalid);
}

#[test]
fn a_header_value_with_control_or_non_ascii_bytes_is_refused_not_stripped() {
    for odd in [
        "line\r\nx-injected: 1",
        "nul\0byte",
        "tab\there",
        "café",
        " leading",
        "trailing ",
    ] {
        let mut p = parts("https://api.example.com/", &[], None);
        let refusal = run(
            r#"[{"kind":"header","name":"x-key","template":"{{odd}}"}]"#,
            odd,
            &mut p,
        )
        .unwrap_err();
        assert_eq!(refusal.code, Code::SecretFormatUnsupported, "{odd:?}");
        let shown = format!("{refusal:?} {refusal}");
        assert!(!shown.contains(odd.trim()), "{shown}");
        assert!(p.headers().is_empty());
    }
}

#[test]
fn totp_code_goes_where_a_template_reads_it() {
    let mut p = parts("https://api.example.com/", &[], None);
    run(
        r#"[{"kind":"totp","seed":"seed","into":"otp","digits":8},
            {"kind":"header","name":"x-otp","template":"{{otp}}"}]"#,
        "x",
        &mut p,
    )
    .unwrap();
    let key = totp::decode_seed(b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
    let params = Params {
        digits: 8,
        period: 30,
        algorithm: Algorithm::Sha1,
    };
    let expected = totp::code(&key, NOW, params).unwrap();
    assert_eq!(header(&p, "x-otp"), vec![expected.as_str()]);
}

#[test]
fn sql_login_and_sigv4_are_resolved_for_their_kinds_not_written() {
    let rules: Vec<InjectRule> = serde_json::from_str(
        r#"[{"kind":"sql_login","username":"username","password":"token","database":"username"},
            {"kind":"sigv4","access_key_id":"username","secret_access_key":"token","region":"eu-west-1","service":"s3"}]"#,
    )
    .unwrap();
    let fields = fields("x");
    let plan = InjectPlan::build(&rules, &fields, NOW).unwrap();
    let sql = plan.sql_login().unwrap();
    assert!(matches!(sql.username, FieldValue::Agent("robot")));
    assert_eq!(sql.password.len(), TOKEN.len());
    let sigv4 = plan.sigv4().unwrap();
    assert_eq!(
        (sigv4.region.as_str(), sigv4.service.as_str()),
        ("eu-west-1", "s3")
    );
    assert!(sigv4.session_token.is_none());
    assert!(plan.reserved_headers().contains(&"x-amz-date"));
    let mut p = parts("https://api.example.com/a?b=c", &[("accept", "x")], None);
    plan.apply(&mut p).unwrap();
    assert_eq!(p.target().as_str(), "/a?b=c");
    assert_eq!(p.headers().len(), 1);
}

#[test]
fn the_target_is_origin_form_only() {
    // RequestParts has no scheme, host or port: a rule can only write path, query, headers, body.
    let p = parts("https://api.example.com:8443/", &[], None);
    assert_eq!(p.target().as_str(), "/");
    let p = parts("https://api.example.com/a/b/?x&y=", &[], None);
    assert_eq!(p.target().as_str(), "/a/b/?x&y=");
}
