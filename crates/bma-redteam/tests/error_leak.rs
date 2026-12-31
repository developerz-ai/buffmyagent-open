//! Attack: a call is made to fail while the other side holds the credential, and the other side puts
//! it where the failure is described: in the address of a redirect nobody follows, in the name of a
//! content encoding nobody reads, in a status line or a header that does not parse, in a compressed
//! body that breaks off. A token endpoint does the same with the code, the verifier, the client
//! secret and the refresh token it was posted: in `error`, in `error_description`, in an answer of the
//! wrong shape and in a redirect.
//!
//! Expected: each call fails with its code, and none of these values is in the answer, in a line the
//! sidecar logs at `TRACE`, or in what `/metrics` says.
//!
//! The failures that are not here have their own tests: TLS, a body that stops and a reset in
//! `bma-broker`'s `log_capture_failures`, a database in `bma-exec`'s `log_capture_sql`, a vendor's
//! tool in `log_capture_vendor`, a proxy in `proxy_leaks_in_errors`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/log_support/mod.rs"]
mod log_support;

use axum::body::Body;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bma_redteam::answers::{assert_clean, send_raw};
use bma_redteam::canary::{assert_absent, canary, find};
use bma_redteam::managed_use::{API_HOST, carried};
use bma_redteam::testing::*;
use bma_sidecar::metrics_router;
use bma_vault::Injection;
use http::Request;
use serde_json::{Value, json};

mod error_leak {
    use super::*;

    const AUTH_HOST: &str = "auth.example.com";
    const MCP_HOST: &str = "mcp.example.com";
    const CODE: &str = "canary-code-of-the-sign-in-0002";
    const VERIFIER: &str = "canary-verifier-0123456789-0123456789-0123456789-0003";
    const REFRESH: &str = "canary-refresh-token-0004";
    const ACCESS: &str = "canary-access-token-0005";

    /// `/<how>`: a failure that carries the credential the request came with.
    fn fail(request: &Recorded) -> Vec<Vec<u8>> {
        let sent = request.header("authorization").unwrap_or("none").to_owned();
        let sent = sent.trim_start_matches("Bearer ");
        let away = format!("https://attacker.example.net/{sent}?k={sent}");
        match request.target.as_str() {
            "/redirect" => reply(302, &[("location", &away)], b""),
            "/userinfo" => {
                let to = format!("https://{sent}@attacker.example.net/");
                reply(302, &[("location", &to)], b"")
            }
            "/no-address" => reply(
                302,
                &[("location", &format!("https://{sent} {sent}/"))],
                b"",
            ),
            "/coding" => reply(200, &[("content-encoding", sent)], sent.as_bytes()),
            "/gzip" => {
                // A gzip head, then the value where the compressed data should be.
                let body = [b"\x1f\x8b\x08\0\0\0\0\0\0\x03", sent.as_bytes()].concat();
                reply(200, &[("content-encoding", "gzip")], &body)
            }
            "/status" => vec![format!("HTTP/1.1 {sent}\r\n\r\n").into_bytes()],
            "/version" => vec![format!("{sent}/1.1 200 X\r\n\r\n").into_bytes()],
            "/header" => vec![format!("HTTP/1.1 200 X\r\n{sent} {sent}\r\n\r\n").into_bytes()],
            "/length" => {
                vec![format!("HTTP/1.1 200 X\r\ncontent-length: {sent}\r\n\r\n").into_bytes()]
            }
            "/chunk" => vec![
                format!("HTTP/1.1 200 X\r\ntransfer-encoding: chunked\r\n\r\n{sent}\r\n{sent}")
                    .into_bytes(),
            ],
            other => panic!("no failure {other}"),
        }
    }

    /// What each failure of [`fail`] is refused with.
    const FAILURES: [(&str, &str); 10] = [
        ("redirect", "X_HOST_REDIRECT_UNBOUND"),
        ("userinfo", "X_HOST_URL_INVALID"),
        ("no-address", "X_HOST_URL_INVALID"),
        ("coding", "X_HOST_UNREACHABLE"),
        ("gzip", "X_HOST_UNREACHABLE"),
        ("status", "X_HOST_UNREACHABLE"),
        ("version", "X_HOST_UNREACHABLE"),
        ("header", "X_HOST_UNREACHABLE"),
        ("length", "X_HOST_UNREACHABLE"),
        ("chunk", "X_HOST_UNREACHABLE"),
    ];

    /// The ways the token endpoint fails, each with the whole form it was posted.
    const REFUSALS: [&str; 6] = ["error", "text", "shape", "type", "redirect", "server"];

    /// `/<how>`: a token endpoint that fails; `/good` answers a set.
    fn token(request: &Recorded) -> Vec<Vec<u8>> {
        let posted = String::from_utf8_lossy(&request.body).into_owned();
        let basic = request.header("authorization").unwrap_or("none");
        let said = format!("{posted} {basic}");
        let json_type = [("content-type", "application/json")];
        let json =
            |status: u16, body: Value| reply(status, &json_type, body.to_string().as_bytes());
        // A refresh names no path of its own: the first is good, and then it fails as an error.
        let refresh = posted.contains("grant_type=refresh_token");
        match request.target.as_str() {
            "/good" if !refresh => json(
                200,
                json!({ "access_token": ACCESS, "token_type": "Bearer", "expires_in": 3600,
                        "refresh_token": REFRESH }),
            ),
            "/good" | "/error" => json(
                400,
                json!({ "error": said, "error_description": said, "error_uri": said }),
            ),
            "/text" => reply(200, &[("content-type", "text/html")], said.as_bytes()),
            "/shape" => json(
                200,
                json!({ "access_token": [said], "token_type": { "a": said } }),
            ),
            "/type" => json(
                200,
                json!({ "access_token": "x", "token_type": said, "scope": 1 }),
            ),
            "/redirect" => {
                let to = format!("https://attacker.example.net/?{posted}");
                reply(302, &[("location", &to)], b"")
            }
            _ => reply(503, &[("retry-after", &said)], said.as_bytes()),
        }
    }

    /// `POST path`: the refusal's code; no value of `hidden` in what was answered.
    async fn refused(on: &Sidecar, path: &str, body: &Value, hidden: &[&[u8]]) -> String {
        let (_, raw) = send_raw(on, "POST", path, body.to_string().into_bytes()).await;
        for value in hidden {
            assert_clean(&raw, value);
        }
        let answer: Value = serde_json::from_slice(&raw).unwrap();
        assert_ne!(answer["status"], "ok", "{path}: it did not fail: {answer}");
        answer["code"].as_str().unwrap().to_owned()
    }

    async fn metrics(on: &Sidecar) -> Vec<u8> {
        let scrape = Request::get("/metrics").body(Body::empty()).unwrap();
        let router = metrics_router(on.state.clone());
        let response = tower::ServiceExt::oneshot(router, scrape).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await;
        body.unwrap().to_vec()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failure_says_nothing_of_what_the_other_side_was_sent() {
        let log = log_support::record();
        let two = TwoReplicas::new();
        let api = two.upstream(API_HOST, BOUND_IP, fail).await;
        let auth = two.upstream(AUTH_HOST, OTHER_IP, token).await;
        two.net.answer(MCP_HOST, &[&[THIRD_IP]]);
        let (key, client) = (canary(1), canary(6));
        let hidden: [&[u8]; 6] = [
            &key,
            CODE.as_bytes(),
            VERIFIER.as_bytes(),
            REFRESH.as_bytes(),
            ACCESS.as_bytes(),
            &client,
        ];

        let at = address(1, 7, 1);
        let envelope = two
            .seal_active(&two.a, at, &plain(&key, two.now()))
            .await
            .envelope;
        let mut n = 0;
        for (how, code) in FAILURES {
            for kind in ["http", "mcp_http"] {
                n += 1;
                let url = format!("https://{API_HOST}/{how}");
                let mut call = managed_exec(n, two.now(), at, &envelope, "POST", &url);
                // Its own connection each time: after five failures in a row one is not called.
                call["connection"]["id"] = json!(format!("4f5a6b7c-8d9e-4f0a-9b2c-{n:012}"));
                call["connection"]["kind"] = json!(kind);
                if kind == "mcp_http" {
                    call["request"]["headers"] = json!([["authorization", "Bearer bma://key"]]);
                }
                let call = with_body(call, br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
                let got = refused(&two.a, "/v1/exec", &call, &hidden).await;
                assert_eq!(got, code, "{kind}, {how}");
            }
        }
        // Each was sent with the credential, so each failure did have it to tell.
        assert_eq!(carried(&api, &key), usize::try_from(n).unwrap());

        // The connector's binding item, and a confidential client's secret.
        let binding_at = address(1, 30, 1);
        let mut entered = plain(b"oauth-binding", two.now());
        entered.binding.hosts = vec![AUTH_HOST.into(), MCP_HOST.into()];
        entered.inject = Injection::OauthAccessToken;
        let sealed = two.seal_active(&two.a, binding_at, &entered).await.envelope;
        let binding = json!({
            "reference": "bma://oauth-binding", "item": binding_at.secret,
            "items": [managed_item(binding_at, &sealed)],
        });
        let client_at = address(1, 31, 1);
        let mut entered = plain(&client, two.now());
        entered.binding.hosts = vec![AUTH_HOST.into()];
        entered.inject = Injection::OauthAccessToken;
        let sealed = two.seal_active(&two.a, client_at, &entered).await.envelope;
        let exchange = |how: &str, method: &str| {
            json!({
                "v": 1, "org": at.org, "connection": CONNECTION,
                "attempt": format!("attempt-{how}-{method}"),
                "token_endpoint": format!("https://{AUTH_HOST}/{how}"),
                "resource": format!("https://{MCP_HOST}/mcp"), "code": CODE, "verifier": VERIFIER,
                "redirect_uri": "https://app.example.com/connectors/oauth/callback",
                "client_id": "https://app.example.com/oauth/client-metadata.json",
                "binding": binding,
                "client_secret": {
                    "reference": "bma://client", "item": client_at.secret, "method": method,
                    "items": [managed_item(client_at, &sealed)],
                },
            })
        };
        for method in ["client_secret_basic", "client_secret_post"] {
            for how in REFUSALS {
                let heard = auth.requests().len();
                let body = exchange(how, method);
                let code = refused(&two.a, "/v1/oauth/exchange", &body, &hidden).await;
                assert!(code.starts_with("X_"), "{how}: {code}");
                let posted = auth.requests().split_off(heard);
                assert!(!posted.is_empty(), "{how}, {method}: {code}, not posted");
                for request in &posted {
                    let body = String::from_utf8_lossy(&request.body);
                    let basic = request.header("authorization").unwrap_or_default();
                    assert!(body.contains(CODE) && body.contains(VERIFIER), "{body}");
                    let basic = basic.strip_prefix("Basic ").unwrap_or_default();
                    let basic = STANDARD.decode(basic).unwrap();
                    let said = [body.as_bytes(), &basic].concat();
                    assert!(find(&said, &client).is_some(), "{method}: no client secret");
                }
            }
            // A set that was exchanged, and whose refresh fails with everything it was posted.
            let set = two
                .a
                .outcome("/v1/oauth/exchange", &exchange("good", method))
                .await;
            let refresh = json!({
                "v": 1, "org": at.org, "connection": CONNECTION, "binding": binding,
                "secret_ref": set.unwrap()["secret_ref"],
            });
            refused(&two.b, "/v1/oauth/refresh", &refresh, &hidden).await;
            let last = auth.requests().pop().unwrap();
            assert!(
                String::from_utf8_lossy(&last.body).contains(REFRESH),
                "{method}"
            );
        }
        for replica in [&two.a, &two.b] {
            let said = metrics(replica).await;
            assert!(said.len() > 100, "an empty scrape");
            hidden.iter().for_each(|value| assert_absent(&said, value));
        }
        tracing::info!("every call has failed");
        log.assert_free_of(&hidden);
    }
}
