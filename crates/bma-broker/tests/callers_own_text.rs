//! What the caller wrote comes back as the caller wrote it: the URL of a call that followed no
//! redirect and a header name in a refusal are its own text, no part of an answer, so they are
//! not compared with the secret (docs/trust.md). After a redirect the URL is a server's text and
//! is scrubbed. A secret a rule or an injection wrote into the URL is in neither.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;

use bma_broker::inject_plan::Fields;
use bma_broker::{Credential, InjectPlan, InjectRule, Injection, Scope, SecretBytes};
use bma_types::Code;
use support::{binding, broker, call, reply, single};

/// Lower case letters and digits: also a header name. Made up at run time.
fn words() -> String {
    ["made", "up", "words", "0001"].concat()
}

/// Answers `/moved?…` with a redirect to `/landed` with the same query; echoes nothing else.
fn quiet() -> support::Handler {
    Arc::new(|request| match request.target.strip_prefix("/moved") {
        Some(query) => reply(307, &[("location", &format!("/landed{query}"))], b""),
        None => reply(200, &[], b"ok"),
    })
}

#[tokio::test]
async fn a_url_that_followed_no_redirect_is_answered_as_the_caller_gave_it() {
    let (net, pki, _server) = single(quiet()).await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let secret = SecretBytes::new(words().into_bytes());
    for injection in [Injection::Bearer, Injection::Query { name: "key".into() }] {
        for written in [words(), "another-text".to_owned()] {
            let url = format!("https://api.example.com/v1?q={written}");
            let mut request = call(&url, &hosts, &scope);
            request.credential = Some(Credential {
                injection: &injection,
                secret: &secret,
            });
            let fetched = broker(&net, &pki).fetch(request).await.unwrap();
            assert_eq!(fetched.final_url, url);
            assert_eq!(fetched.redactions(), 0, "{written}");
        }
    }
}

#[tokio::test]
async fn a_secret_written_into_the_url_is_in_no_final_url() {
    let (net, pki, server) = single(quiet()).await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut fields = Fields::new();
    let value = SecretBytes::new(words().into_bytes());
    fields.insert_sealed("api_key", value).unwrap();
    let rules: Vec<InjectRule> =
        serde_json::from_str(r#"[{"kind":"query","name":"key","template":"{{api_key}}"}]"#)
            .unwrap();
    let plan = InjectPlan::build(&rules, &fields, 1_900_000_000).unwrap();
    let secret = SecretBytes::new(words().into_bytes());
    let query = Injection::Query { name: "key".into() };
    let direct = "https://api.example.com/v1?a=1";
    let moved = "https://api.example.com/moved?a=1";
    let landed = "https://api.example.com/landed?a=1&key=[redacted]";
    for (url, answered) in [(direct, direct), (moved, landed)] {
        for by_rule in [false, true] {
            let mut request = call(url, &hosts, &scope);
            if by_rule {
                request.plan = Some(&plan);
            } else {
                request.credential = Some(Credential {
                    injection: &query,
                    secret: &secret,
                });
            }
            let fetched = broker(&net, &pki).fetch(request).await;
            let sent = server.requests();
            assert!(sent.last().unwrap().target.contains(&words()));
            match fetched {
                Ok(fetched) => assert_eq!(fetched.final_url, answered, "{by_rule}"),
                // The location already holds the parameter a single value is written to.
                Err(refusal) => assert_eq!(
                    (by_rule, url, refusal.code),
                    (false, moved, Code::HostUrlInvalid)
                ),
            }
        }
    }
}

#[tokio::test]
async fn a_header_name_in_a_refusal_is_the_callers_own() {
    let (net, pki, server) = single(quiet()).await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let secret = SecretBytes::new(words().into_bytes());
    for name in [words(), "another-name".to_owned()] {
        let mut request = call("https://api.example.com/v1", &hosts, &scope);
        request.credential = Some(Credential {
            injection: &Injection::Bearer,
            secret: &secret,
        });
        request.headers = vec![(name.clone(), "a".into()), (name.clone(), "b".into())];
        let refused = broker(&net, &pki).fetch(request).await.err().unwrap();
        assert_eq!(refused.code, Code::HostUrlInvalid);
        assert_eq!(refused.meta, [("header", name)]);
    }
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn a_header_value_outside_printable_ascii_is_refused_and_nothing_is_sent() {
    let (net, pki, server) = single(quiet()).await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    for value in [
        "Jos\u{e9}",
        "\u{a0}",
        "a\u{202e}b",
        "a\u{85}b",
        "\u{1f600}",
        "a\u{7f}b",
        "a\r\nb: c",
        "a\0b",
    ] {
        let mut request = call("https://api.example.com/v1", &hosts, &scope);
        request.headers = vec![("x-note".into(), value.into())];
        let refused = broker(&net, &pki).fetch(request).await.err();
        let refused = refused.unwrap_or_else(|| panic!("{value:?} was sent"));
        assert_eq!(refused.code, Code::HostUrlInvalid, "{value:?}");
        assert_eq!(refused.meta, [("header", "x-note".to_owned())]);
    }
    assert_eq!(server.connections(), 0);
}
