//! Injection: each kind writes the secret where the sealed item says, and a reflected copy is
//! scrubbed. A bad injection is refused.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_broker::{Injection, Warning};
use bma_types::{BasicKey, Code};
use support::{reply, run_with};

const SECRET: &str = "canary-header-secret";

#[tokio::test]
async fn basic_header_and_query_injections_write_where_the_sealed_item_says() {
    let echo: support::Handler = Arc::new(|request| {
        let body = format!(
            "{} {} {}",
            request.target,
            request.header("authorization").unwrap_or("-"),
            request.header("x-api-key").unwrap_or("-")
        );
        reply(200, &[], body.as_bytes())
    });
    let basic = Injection::Basic {
        username: "robot".into(),
    };
    let (fetched, server) = run_with(
        echo.clone(),
        basic,
        SECRET.as_bytes(),
        "https://api.example.com/",
        |_| {},
    )
    .await;
    let pair = STANDARD.encode(format!("robot:{SECRET}"));
    assert_eq!(
        server.requests()[0].header("authorization"),
        Some(format!("Basic {pair}").as_str())
    );
    assert_eq!(
        fetched.unwrap().body.collect().await.unwrap().as_ref(),
        b"/ Basic [redacted] -"
    );

    let header = Injection::Header {
        name: "x-api-key".into(),
        prefix: "Key ".into(),
    };
    let (fetched, server) = run_with(
        echo.clone(),
        header,
        SECRET.as_bytes(),
        "https://api.example.com/",
        |_| {},
    )
    .await;
    assert_eq!(
        server.requests()[0].header("x-api-key"),
        Some("Key canary-header-secret")
    );
    assert_eq!(
        fetched.unwrap().body.collect().await.unwrap().as_ref(),
        b"/ - Key [redacted]"
    );

    let query = Injection::Query { name: "key".into() };
    let (fetched, server) = run_with(
        echo.clone(),
        query.clone(),
        b"canary secret&",
        "https://api.example.com/v1?a=1",
        |_| {},
    )
    .await;
    assert_eq!(
        server.requests()[0].target,
        "/v1?a=1&key=canary%20secret%26"
    );
    let fetched = fetched.unwrap();
    assert_eq!(fetched.final_url, "https://api.example.com/v1?a=1");
    assert_eq!(
        fetched.body.collect().await.unwrap().as_ref(),
        b"/v1?a=1&key=[redacted] - -"
    );
    let (fetched, server) = run_with(
        echo,
        query,
        SECRET.as_bytes(),
        "https://api.example.com/v1?key=mine",
        |_| {},
    )
    .await;
    assert_eq!(fetched.err().unwrap().code, Code::HostUrlInvalid);
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn a_user_name_that_is_the_key_is_sent_in_its_pair_and_scrubbed_alone() {
    for status in [200, 401] {
        for (pair, key, answer) in [
            (
                "canary-user-token:",
                BasicKey::Username,
                "[redacted]|[redacted]|[redacted]|",
            ),
            (
                "canary-user-token:x-oauth-basic",
                BasicKey::Username,
                "[redacted]|[redacted]|[redacted]|x-oauth-basic",
            ),
            (
                "canary-user-token:canary-password",
                BasicKey::Both,
                "[redacted]|[redacted]|[redacted]|[redacted]",
            ),
        ] {
            // As a server may show a login: the header, the pair, and each half.
            let echo: support::Handler = Arc::new(move |request| {
                let sent = request.header("authorization").unwrap();
                let sent = sent.strip_prefix("Basic ").unwrap();
                let pair = String::from_utf8(STANDARD.decode(sent).unwrap()).unwrap();
                let (username, password) = pair.split_once(':').unwrap();
                let body = format!("{sent}|{pair}|{username}|{password}");
                reply(status, &[("x-request-id", username)], body.as_bytes())
            });
            let inject = Injection::BasicPair { key };
            let url = "https://api.example.com/";
            let (fetched, server) = run_with(echo, inject, pair.as_bytes(), url, |_| {}).await;
            assert_eq!(
                server.requests()[0].header("authorization"),
                Some(format!("Basic {}", STANDARD.encode(pair)).as_str())
            );
            let fetched = fetched.unwrap();
            let login = fetched
                .headers
                .iter()
                .find(|(name, _)| name == "x-request-id");
            assert_eq!(login.unwrap().1, "[redacted]");
            let body = fetched.body.collect().await.unwrap();
            assert_eq!(String::from_utf8_lossy(&body), answer, "{status}");
        }
    }
}

/// The needles of a long value are built on another thread. What stands beside a key counts nothing
/// against the limit of the page and URL spellings, there as here.
#[tokio::test]
async fn a_key_beside_a_long_text_is_scrubbed_in_every_spelling() {
    let token = format!("canary<user>&token{}", "k".repeat(9 * 1024));
    let aws = Injection::AwsSigv4 {
        region: "us-east-1".into(),
        service: "execute-api".into(),
    };
    let json = format!(
        r#"{{"access_key_id":"PLAINKEYID","secret_access_key":"plainsecretkeyword","session_token":"{token}"}}"#
    );
    let pair = Injection::BasicPair {
        key: BasicKey::Username,
    };
    let short = "canary<user>&token".to_owned();
    let long = format!("{short}:{}", "x".repeat(17 * 1024));
    for (inject, value, key) in [(aws, json, token), (pair, long, short)] {
        let page = key
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let url = key
            .replace('&', "%26")
            .replace('<', "%3C")
            .replace('>', "%3E");
        let echo: support::Handler =
            Arc::new(move |_| reply(200, &[], format!("{key}|{page}|{url}").as_bytes()));
        let host = "https://api.example.com/";
        let (fetched, _) = run_with(echo, inject, value.as_bytes(), host, |_| {}).await;
        let body = fetched.unwrap().body.collect().await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&body),
            "[redacted]|[redacted]|[redacted]"
        );
    }
}

#[tokio::test]
async fn a_short_key_in_a_pair_warns_as_it_does_alone() {
    for (pair, key, warns) in [
        ("toke:x-oauth-basic", BasicKey::Username, true),
        ("canary-user-token:w0rd", BasicKey::Both, true),
        // The password is no key here: nobody looks for it.
        ("canary-user-token:w0rd", BasicKey::Username, false),
        ("canary-user-token:canary-password", BasicKey::Both, false),
    ] {
        let echo: support::Handler = Arc::new(|_| reply(200, &[], b""));
        let inject = Injection::BasicPair { key };
        let url = "https://api.example.com/";
        let (fetched, _) = run_with(echo, inject, pair.as_bytes(), url, |_| {}).await;
        let warned = fetched.unwrap().warnings.contains(&Warning::ShortSecret);
        assert_eq!(warned, warns, "{pair}");
    }
}

#[tokio::test]
async fn a_pair_without_a_key_that_can_be_found_again_is_not_sent() {
    for (pair, key) in [
        ("no-colon", BasicKey::Username),
        ("abc:password", BasicKey::Username),
        ("canary\nuser-token:", BasicKey::Username),
        ("canary-user-token:", BasicKey::Both),
    ] {
        let echo: support::Handler = Arc::new(|_| reply(200, &[], b""));
        let inject = Injection::BasicPair { key };
        let url = "https://api.example.com/";
        let (fetched, server) = run_with(echo, inject, pair.as_bytes(), url, |_| {}).await;
        assert_eq!(fetched.err().unwrap().code, Code::SecretValueInvalid);
        assert_eq!(server.connections(), 0, "{pair}");
    }
}

#[tokio::test]
async fn aws_signing_signs_after_the_binding_check_and_its_key_is_scrubbed() {
    let echo: support::Handler = Arc::new(|request| {
        let auth = request.header("authorization").unwrap().to_owned();
        reply(
            200,
            &[],
            format!("{auth} leaked=plainsecretkeyword").as_bytes(),
        )
    });
    let value = br#"{"access_key_id":"PLAINKEYID","secret_access_key":"plainsecretkeyword"}"#;
    let aws = Injection::AwsSigv4 {
        region: "us-east-1".into(),
        service: "execute-api".into(),
    };
    let (fetched, server) = run_with(echo, aws, value, "https://api.example.com/v1", |_| {}).await;
    let seen = &server.requests()[0];
    let auth = seen.header("authorization").unwrap();
    let scope: Vec<&str> = auth.split(['=', '/', ',']).take(6).collect();
    assert_eq!(
        scope,
        [
            "AWS4-HMAC-SHA256 Credential",
            "PLAINKEYID",
            "20231114",
            "us-east-1",
            "execute-api",
            "aws4_request"
        ],
        "{auth}"
    );
    assert_eq!(seen.header("x-amz-date"), Some("20231114T221320Z"));
    let body = fetched.unwrap().body.collect().await.unwrap();
    assert!(String::from_utf8_lossy(&body).ends_with("leaked=[redacted]"));
}

#[test]
fn bad_injections_are_refused() {
    for name in [
        "Host",
        "host",
        "content-length",
        "cookie",
        "transfer-encoding",
        "x-forwarded-for",
        "connection",
        "upgrade",
        "te",
        "proxy-authorization",
        "http2-settings",
        "",
        "a b",
        &"a".repeat(65),
    ] {
        let injection = Injection::Header {
            name: name.to_owned(),
            prefix: String::new(),
        };
        assert_eq!(
            injection.validate(),
            Err(Code::SecretFormatUnsupported),
            "{name:?}"
        );
    }
    let parsed: Injection =
        serde_json::from_str(r#"{"kind":"header","name":"x-api-key","prefix":"Key "}"#).unwrap();
    assert_eq!(parsed.validate(), Ok(()));
    assert!(serde_json::from_str::<Injection>(r#"{"kind":"cookie"}"#).is_err());
    assert!(
        serde_json::from_str::<Injection>(r#"{"kind":"basic","username":"a","extra":1}"#).is_err()
    );
}
