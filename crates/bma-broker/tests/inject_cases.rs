//! Injection: each kind writes the secret where the sealed item says, and a reflected copy is
//! scrubbed. A bad injection is refused.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_broker::Injection;
use bma_types::Code;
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
