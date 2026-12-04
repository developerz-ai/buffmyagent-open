//! Prepared needles belong to one credential: the exact secret under the exact injection. A call
//! with anything else builds its own, so every form of what it sent is scrubbed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;

use bma_broker::{Credential, Injection, PreparedScrub, Scope, SecretBytes};
use support::{BOUND_IP, Net, Pki, Server, binding, broker, call, reply};

/// One call with `secret` under `injection` against a host that answers `echo`, handed
/// `prepared`; the body as the caller gets it.
async fn echoed(
    secret: &SecretBytes,
    injection: &Injection,
    echo: &[u8],
    prepared: &PreparedScrub,
) -> Vec<u8> {
    let pki = Pki::new();
    let echo = echo.to_vec();
    let handler: support::Handler = Arc::new(move |_| reply(200, &[], &echo));
    let server = Server::start(pki.server(&["api.example.com"], &[b"http/1.1"]), handler).await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut request = call("https://api.example.com/", &hosts, &scope);
    request.credential = Some(Credential { injection, secret });
    let mut fetched = broker(&net, &pki)
        .fetch_prepared(request, prepared)
        .await
        .unwrap();
    let mut body = Vec::new();
    while let Some(chunk) = fetched.body.next_chunk().await {
        body.extend_from_slice(&chunk.unwrap());
    }
    body
}

/// Needles prepared for a value as a bearer know nothing of the keys an AWS injection reads out
/// of the same value.
#[tokio::test]
async fn needles_prepared_as_a_bearer_are_not_used_for_the_same_value_as_aws_keys() {
    let value =
        br#"{"access_key_id":"AKIDEXAMPLE","secret_access_key":"plain-words-not-a-key-0001"}"#;
    let secret = SecretBytes::new(value.to_vec());
    let prepared = PreparedScrub::new(Credential {
        injection: &Injection::Bearer,
        secret: &secret,
    })
    .unwrap();
    let aws = Injection::AwsSigv4 {
        region: "us-east-1".into(),
        service: "s3".into(),
    };
    let body = echoed(
        &secret,
        &aws,
        b"bad signature for plain-words-not-a-key-0001",
        &prepared,
    )
    .await;
    assert_eq!(body, b"bad signature for [redacted]");
}

/// A second secret that happens to equal one encoding of the prepared one is scrubbed whole by
/// its needles, yet none of its own encodings is among them.
#[tokio::test]
async fn needles_are_not_used_for_a_secret_that_equals_an_encoding_of_theirs() {
    let ours = SecretBytes::new(b"token-of-this-credential".to_vec());
    let prepared = PreparedScrub::new(Credential {
        injection: &Injection::Bearer,
        secret: &ours,
    })
    .unwrap();
    let other = hex::encode(b"token-of-this-credential");
    let echo = format!("you sent {}", hex::encode(&other));
    let body = echoed(
        &SecretBytes::new(other.into_bytes()),
        &Injection::Bearer,
        echo.as_bytes(),
        &prepared,
    )
    .await;
    assert_eq!(body, b"you sent [redacted]");
}

/// The same secret under the same injection still uses them.
#[tokio::test]
async fn the_credential_they_were_built_for_is_scrubbed() {
    let ours = SecretBytes::new(b"token-of-this-credential".to_vec());
    let prepared = PreparedScrub::new(Credential {
        injection: &Injection::Bearer,
        secret: &ours,
    })
    .unwrap();
    let body = echoed(
        &ours,
        &Injection::Bearer,
        b"a token-of-this-credential z",
        &prepared,
    )
    .await;
    assert_eq!(body, b"a [redacted] z");
}
