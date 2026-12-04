//! A call whose credential is a sealed form (slice 104/27): the plan's rules are written into
//! every hop after the binding admitted it, the caller's copies of the headers a rule writes are
//! dropped, every sealed field is scrubbed from the answer, and a call that carries both a plan
//! and a single credential is refused before anything is sent.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;

use bma_broker::inject_plan::Fields;
use bma_broker::{Credential, InjectPlan, InjectRule, Injection, Scope, SecretBytes};
use bma_types::Code;
use bytes::Bytes;
use http::Method;
use support::{binding, broker, call, reply, single};

const NOW: u64 = 1_900_000_000;

/// Plain words, built at run time: no literal here reads as a credential.
fn words(n: u32) -> String {
    format!("made-up-words-for-a-test-{n:04}")
}

fn fields() -> Fields {
    let mut fields = Fields::new();
    for (name, n) in [("api_key", 1), ("password", 2), ("unsent", 3)] {
        let value = SecretBytes::new(words(n).into_bytes());
        fields.insert_sealed(name, value).unwrap();
    }
    fields.insert_agent("username", "ada".to_owned()).unwrap();
    fields
}

fn rules() -> Vec<InjectRule> {
    serde_json::from_str(
        r#"[{"kind":"header","name":"X-Api-Key","template":"{{api_key}}"},
            {"kind":"json_body","pointer":"/auth/password","template":"{{password}}"},
            {"kind":"query","name":"user","template":"{{username}}"}]"#,
    )
    .unwrap()
}

/// Echoes what it received: the key header, the target and the body.
fn echo() -> support::Handler {
    Arc::new(|request| {
        if request.target.starts_with("/moved") {
            return reply(307, &[("location", "https://api.example.com/login")], b"");
        }
        let key = request.header("x-api-key").unwrap_or("none");
        let body = String::from_utf8_lossy(&request.body);
        let text = format!("{key} {} {body} {}", request.target, words(3));
        reply(200, &[("content-type", "text/plain")], text.as_bytes())
    })
}

#[tokio::test]
async fn a_plan_writes_every_hop_and_its_fields_are_scrubbed() {
    let (net, pki, server) = single(echo()).await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let (fields, rules) = (fields(), rules());
    let plan = InjectPlan::build(&rules, &fields, NOW).unwrap();
    let mut request = call("https://api.example.com/moved?user=mallory", &hosts, &scope);
    request.method = Method::POST;
    request.headers = vec![
        ("content-type".into(), "application/json".into()),
        // The caller's own copy of a header a rule writes: dropped.
        ("x-api-key".into(), "the-callers-own".into()),
    ];
    request.body = Bytes::from_static(br#"{"auth":{"password":"{{password}}"}}"#);
    request.plan = Some(&plan);
    let mut fetched = broker(&net, &pki).fetch(request).await.unwrap();
    let mut body = Vec::new();
    while let Some(chunk) = fetched.body.next_chunk().await {
        body.extend_from_slice(&chunk.unwrap());
    }
    let sent = server.requests();
    assert_eq!(sent.len(), 2, "the redirect was followed");
    for hop in &sent {
        assert_eq!(hop.header("x-api-key"), Some(words(1).as_str()));
        assert_eq!(hop.headers_named("x-api-key"), 1);
        assert!(hop.target.ends_with("user=ada"), "{}", hop.target);
        let expected = format!(r#"{{"auth":{{"password":"{}"}}}}"#, words(2));
        assert_eq!(String::from_utf8_lossy(&hop.body), expected);
    }
    // The answer echoed the key, the password and a sealed field no rule sent: none came back.
    let text = String::from_utf8_lossy(&body);
    for n in 1..=3 {
        assert!(!text.contains(&words(n)), "{text}");
    }
    assert_eq!(text.matches("[redacted]").count(), 3, "{text}");
    assert!(text.contains("user=ada"));
}

#[tokio::test]
async fn a_call_with_a_plan_and_a_credential_is_refused_before_it_is_sent() {
    let (net, pki, server) = single(echo()).await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let (fields, rules) = (fields(), rules());
    let plan = InjectPlan::build(&rules, &fields, NOW).unwrap();
    let secret = SecretBytes::new(words(9).into_bytes());
    let mut request = call("https://api.example.com/login", &hosts, &scope);
    request.plan = Some(&plan);
    request.credential = Some(Credential {
        injection: &Injection::Bearer,
        secret: &secret,
    });
    let refused = broker(&net, &pki).fetch(request).await.err().unwrap();
    assert_eq!(refused.code, Code::SecretFormatUnsupported);
    assert!(server.requests().is_empty());
    // The marker injection writes nothing on its own: a caller that forgot the plan sends nothing.
    let mut request = call("https://api.example.com/login", &hosts, &scope);
    request.credential = Some(Credential {
        injection: &Injection::Rules,
        secret: &secret,
    });
    let refused = broker(&net, &pki).fetch(request).await.err().unwrap();
    assert_eq!(refused.code, Code::SecretFormatUnsupported);
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn a_plan_that_cannot_be_placed_refuses_the_call() {
    let (net, pki, server) = single(echo()).await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let (fields, rules) = (fields(), rules());
    let plan = InjectPlan::build(&rules, &fields, NOW).unwrap();
    // No JSON body for the body rule to write into.
    let mut request = call("https://api.example.com/login", &hosts, &scope);
    request.plan = Some(&plan);
    let refused = broker(&net, &pki).fetch(request).await.err().unwrap();
    assert!(
        refused.meta.iter().any(|(name, _)| *name == "position"),
        "{refused:?}"
    );
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn a_sigv4_rule_signs_every_hop_with_the_forms_keys() {
    let echo: support::Handler = Arc::new(|request| {
        let seen = request.header("authorization").unwrap_or("none").to_owned();
        reply(200, &[("content-type", "text/plain")], seen.as_bytes())
    });
    let (net, pki, server) = single(echo).await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut fields = Fields::new();
    fields
        .insert_agent("access_key_id", "EXAMPLEKEYID".to_owned())
        .unwrap();
    let key = SecretBytes::new(words(7).into_bytes());
    fields.insert_sealed("secret_access_key", key).unwrap();
    let rules: Vec<InjectRule> = serde_json::from_str(
        r#"[{"kind":"sigv4","access_key_id":"access_key_id",
             "secret_access_key":"secret_access_key","region":"eu-west-1","service":"s3"}]"#,
    )
    .unwrap();
    let plan = InjectPlan::build(&rules, &fields, NOW).unwrap();
    let mut request = call("https://api.example.com/bucket/object", &hosts, &scope);
    // The caller's own signature headers are the rule's to write: dropped.
    request.headers = vec![("x-amz-date".into(), "19700101T000000Z".into())];
    request.plan = Some(&plan);
    let fetched = broker(&net, &pki).fetch(request).await.unwrap();
    assert_eq!(fetched.status, 200);
    let sent = server.requests();
    let signature = sent[0].header("authorization").unwrap();
    assert!(
        signature.starts_with(
            "AWS4-HMAC-SHA256 Credential=EXAMPLEKEYID/20231114/eu-west-1/s3/aws4_request"
        ),
        "{signature}"
    );
    assert_eq!(sent[0].headers_named("x-amz-date"), 1);
    assert_eq!(sent[0].header("x-amz-date"), Some("20231114T221320Z"));
    assert!(sent[0].header("x-amz-content-sha256").is_some());
    assert!(!signature.contains(&words(7)));
}
