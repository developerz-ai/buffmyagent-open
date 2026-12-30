//! Attack: the name a secret is bound to belongs to an attacker, or its zone does. It answers with a
//! public address once and with an address behind the sidecar the next time: between two calls,
//! between a call and the redirect it is answered with, between the sign-in of an MCP connector and
//! its token refresh, or with both addresses in one answer. The machine inside then gets the request,
//! and the credential, code or refresh token in it.
//!
//! Expected: the address that is dialled is the one that was screened. For five minutes a call goes
//! where the first answer led, whatever the name says meanwhile; after that the name is resolved and
//! screened again, and one refused address refuses the whole answer (`X_HOST_PRIVATE_ADDRESS`). The
//! machine inside sees no connection, and is never dialled.
//!
//! Each address on its own is `metadata_and_internal`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::managed_use::API_HOST;
use bma_redteam::testing::*;
use bma_vault::Injection;
use serde_json::{Value, json};

mod dns_rebind {
    use super::*;

    const AUTH_HOST: &str = "auth.example.com";
    const MCP_HOST: &str = "mcp.example.com";
    const LIST: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    /// Where the name leads the second time: this machine, a metadata service, a private network.
    const INSIDE: [&str; 5] = [
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.7",
        "fd00:ec2::254",
        "::ffff:192.168.1.1",
    ];

    /// The bound host: `/hop` leads to another page of its own, a token request gets tokens.
    fn serve(request: &Recorded) -> Vec<Vec<u8>> {
        let json = [("content-type", "application/json")];
        match request.target.as_str() {
            "/hop" => reply(307, &[("location", "/v1/items")], b""),
            "/token" => {
                let tokens = json!({
                    "access_token": "atok-one", "token_type": "Bearer",
                    "expires_in": 3600, "refresh_token": "rtok-one",
                });
                reply(200, &json, tokens.to_string().as_bytes())
            }
            _ => reply(200, &json, b"{}"),
        }
    }

    /// Two replicas, the server at the public address, and the machine inside, which holds a
    /// certificate for the same names: nothing but the address check stands before it.
    async fn world() -> (TwoReplicas, Server, Server) {
        let two = TwoReplicas::new();
        let names = [API_HOST, AUTH_HOST, MCP_HOST];
        let start = || {
            let config = two.pki.server(&names, &[b"http/1.1"]);
            Server::start(config, Arc::new(serve))
        };
        let (public, inside) = (start().await, start().await);
        two.net
            .rest(BOUND_IP, inside.addr)
            .route(BOUND_IP, public.addr);
        (two, public, inside)
    }

    fn untouched(two: &TwoReplicas, inside: &Server, what: &str) {
        assert_eq!(
            inside.connections(),
            0,
            "reached the machine inside: {what}"
        );
        let public: std::net::IpAddr = BOUND_IP.parse().unwrap();
        let dialed = two.net.dialed.lock().unwrap().clone();
        assert!(dialed.iter().all(|ip| *ip == public), "{what}: {dialed:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_name_that_turns_inside_is_never_called_again_nor_by_a_redirect() {
        let (two, public, inside) = world().await;
        let at = address(1, 7, 1);
        let entered = plain(&canary(1), two.now());
        let envelope = two.seal_active(&two.a, at, &entered).await.envelope;
        let mut n = 0;
        let mut send = async |kind: &str, path: &str| -> Value {
            n += 1;
            let url = format!("https://{API_HOST}{path}");
            let mut call = managed_exec(n, two.now(), at, &envelope, "POST", &url);
            call["connection"]["kind"] = json!(kind);
            if kind == "mcp_http" {
                call["request"]["headers"] = json!([["authorization", "Bearer bma://key"]]);
            }
            post_clean(&two.a, "/v1/exec", &with_body(call, LIST), &canary(1)).await
        };
        let mut heard = 0;
        for ip in INSIDE {
            for kind in ["http", "mcp_http"] {
                // A drain forgets the address a name was screened at, as five minutes do.
                let drain = json!({ "org": at.org, "item_ids": [at.secret] });
                for path in ["/v1/items", "/hop"] {
                    let what = format!("{kind} {path}, then {ip}");
                    two.net.answer(API_HOST, &[&[BOUND_IP], &[ip]]);
                    assert_eq!(two.a.post("/v1/drain", &drain).await.0, 200);
                    // Within the five minutes the first answer stands, for the hop too.
                    for _ in 0..2 {
                        let served = send(kind, path).await;
                        untouched(&two, &inside, &format!("{what}: {served}"));
                        assert_eq!(served["status"], "ok", "{what}: {served}");
                        heard += if path == "/hop" { 2 } else { 1 };
                    }
                    assert_eq!(public.requests().len(), heard, "{what}");
                    assert_eq!(two.a.post("/v1/drain", &drain).await.0, 200);
                    let again = send(kind, path).await;
                    untouched(&two, &inside, &format!("{what}: {again}"));
                    assert_eq!(again["code"], "X_HOST_PRIVATE_ADDRESS", "{what}: {again}");
                }
                // Both in one answer, in either order.
                for both in [[BOUND_IP, ip], [ip, BOUND_IP]] {
                    two.net.answer(API_HOST, &[&both]);
                    let mixed = send(kind, "/v1/items").await;
                    untouched(&two, &inside, &format!("{both:?}: {mixed}"));
                    assert_eq!(mixed["code"], "X_HOST_PRIVATE_ADDRESS", "{both:?}: {mixed}");
                }
                assert_eq!(public.requests().len(), heard);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_token_endpoint_that_turns_inside_gets_no_code_and_no_refresh_token() {
        let (two, public, inside) = world().await;
        let at = address(1, 30, 1);
        let mut entered = plain(b"oauth-binding", two.now());
        entered.binding.hosts = vec![AUTH_HOST.into(), MCP_HOST.into()];
        entered.inject = Injection::OauthAccessToken;
        let envelope = two.seal_active(&two.a, at, &entered).await.envelope;
        let binding = json!({
            "reference": "bma://oauth-binding", "item": at.secret,
            "items": [managed_item(at, &envelope)],
        });
        let exchange = |attempt: usize| {
            json!({
                "v": 1, "org": at.org, "connection": CONNECTION,
                "attempt": format!("attempt-{attempt:04}"),
                "token_endpoint": format!("https://{AUTH_HOST}/token"),
                "resource": format!("https://{MCP_HOST}/mcp"), "code": "code-otter-0001",
                "verifier": "verifier-0123456789-0123456789-0123456789-abc",
                "redirect_uri": "https://app.example.com/connectors/oauth/callback",
                "client_id": "https://app.example.com/oauth/client-metadata.json",
                "binding": binding,
            })
        };
        let refused = Err("X_HOST_PRIVATE_ADDRESS".to_owned());
        two.net.answer(MCP_HOST, &[&[BOUND_IP]]);
        for (n, ip) in INSIDE.into_iter().enumerate() {
            // The code and its verifier.
            two.net.answer(AUTH_HOST, &[&[ip]]);
            let answer = two.a.outcome("/v1/oauth/exchange", &exchange(2 * n)).await;
            untouched(&two, &inside, &format!("exchange at {ip}: {answer:?}"));
            assert_eq!(answer, refused, "exchange at {ip}");
            // The refresh token of a set that was exchanged at the public address.
            two.net.answer(AUTH_HOST, &[&[BOUND_IP], &[ip]]);
            let set = two
                .a
                .outcome("/v1/oauth/exchange", &exchange(2 * n + 1))
                .await;
            let refresh = json!({
                "v": 1, "org": at.org, "connection": CONNECTION, "binding": binding,
                "secret_ref": set.unwrap()["secret_ref"],
            });
            let before = public.connections();
            for replica in [&two.a, &two.b] {
                let answer = replica.outcome("/v1/oauth/refresh", &refresh).await;
                untouched(&two, &inside, &format!("refresh at {ip}: {answer:?}"));
                assert_eq!(answer, refused, "refresh at {ip}");
            }
            assert_eq!(public.connections(), before);
        }
    }
}
