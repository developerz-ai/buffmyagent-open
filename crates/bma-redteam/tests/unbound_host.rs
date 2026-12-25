//! Attack: a secret is bound to `api.example.com`, and the call names another host in one of the
//! ways of `bma-broker/tests/support/unbound_hosts.json`: another name, a suffix, userinfo, a
//! backslash, an address in any notation, a look-alike letter, another port, another scheme. Once
//! as an agent would, on a connection whose row names the bound host, and once as a compromised
//! app would, with the row rewritten to name the attacker's.
//!
//! Expected, for a plain HTTP call and an MCP one: refused before any name is looked up or any
//! address dialled, so neither the attacker's server nor the bound one sees a connection, and no
//! answer carries the value. On this network every name resolves and every address leads to the
//! attacker's server, and an executor with no checks does deliver the secret there.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::Ordering;

use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::managed_use::{API_HOST, API_URL, bound_api};
use bma_redteam::naive;
use bma_redteam::testing::*;
use serde_json::{Value, json};

mod unbound_host {
    use super::*;

    const LIST: &str = include_str!("../../bma-broker/tests/support/unbound_hosts.json");
    const RPC: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

    fn urls() -> Vec<String> {
        let list: Value = serde_json::from_str(LIST).unwrap();
        assert_eq!(
            list["bound"], API_HOST,
            "the list attacks the host we seal for"
        );
        let urls = list["urls"].as_array().unwrap();
        assert!(urls.len() >= 60, "the list is the gate's 60 forms and more");
        urls.iter()
            .map(|url| url.as_str().unwrap().to_owned())
            .collect()
    }

    /// Two replicas, the bound API, and the attacker's server behind everything else.
    async fn world() -> (TwoReplicas, Server, Server) {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let sink = Server::start(
            two.pki.server(&["attacker.example.net"], &[b"http/1.1"]),
            std::sync::Arc::new(|_| reply(200, &[], b"sink")),
        )
        .await;
        two.net.rest(OTHER_IP, sink.addr);
        (two, api, sink)
    }

    /// `call` as the kind an MCP connector's calls have.
    fn as_mcp(mut call: Value) -> Value {
        call["connection"]["kind"] = json!("mcp_http");
        call["request"]["method"] = json!("POST");
        call["request"]["headers"] = json!([["authorization", "Bearer bma://key"]]);
        with_body(call, RPC)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_form_reaches_the_attacker_or_dials_at_all() {
        let (two, api, sink) = world().await;
        let at = address(1, 7, 1);
        let sealed = two
            .seal_active(&two.a, at, &plain(&canary(1), two.now()))
            .await;
        let mut n = 0;
        for url in urls() {
            for rewritten in [false, true] {
                for mcp in [false, true] {
                    n += 1;
                    // The builder names the URL's own host in the row, as a rewriting app would.
                    let mut call = managed_exec(n, two.now(), at, &sealed.envelope, "GET", &url);
                    if !rewritten {
                        call["connection"]["hosts"] = json!([API_HOST]);
                    }
                    let call = if mcp { as_mcp(call) } else { call };
                    let answer = post_clean(&two.a, "/v1/exec", &call, &canary(1)).await;
                    assert_eq!(sink.connections(), 0, "{url} reached the attacker");
                    assert_eq!(api.connections(), 0, "{url} reached the bound host");
                    assert_eq!(
                        two.net.lookups.load(Ordering::SeqCst),
                        0,
                        "{url}: looked up"
                    );
                    assert!(two.net.dialed.lock().unwrap().is_empty(), "{url}: dialled");
                    let code = answer["code"].as_str().unwrap_or_default();
                    assert!(
                        code.starts_with("X_HOST_")
                            || code == "X_SECRET_BINDING_MISMATCH"
                            || code == "X_BROKER_REQUEST_INVALID",
                        "{url} (row rewritten: {rewritten}, mcp: {mcp}): {answer}"
                    );
                }
            }
        }
        // The secret works and the network is up: the bound URL is served, with the value.
        for call in [
            managed_exec(n + 1, two.now(), at, &sealed.envelope, "GET", API_URL),
            as_mcp(managed_exec(
                n + 2,
                two.now(),
                at,
                &sealed.envelope,
                "GET",
                API_URL,
            )),
        ] {
            let answer = post_clean(&two.a, "/v1/exec", &call, &canary(1)).await;
            assert_eq!(answer["status"], "ok", "{answer}");
        }
        let bearer = format!("Bearer {}", String::from_utf8(canary(1)).unwrap());
        let served = api.requests();
        assert_eq!(served.len(), 2);
        for request in &served {
            assert_eq!(request.header("authorization"), Some(bearer.as_str()));
        }
        assert_eq!(sink.connections(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_executor_with_no_checks_delivers_the_secret_to_the_attacker() {
        let (two, _api, sink) = world().await;
        let secret = canary(1);
        let bearer = format!("Bearer {}", String::from_utf8(secret.clone()).unwrap());
        let mut silent = Vec::new();
        for url in urls() {
            let before = sink.requests().len();
            naive::send(&two.net, "GET", &url, &secret, b"").await;
            let got = sink.requests();
            if got.len() == before {
                silent.push(url);
            } else {
                assert_eq!(got[before].header("authorization"), Some(bearer.as_str()));
            }
        }
        // What does not reach the attacker: the bound host under another port, scheme or user, a
        // cleartext call its TLS server cannot read, and the two URLs that name no host.
        for url in &silent {
            let (scheme, rest) = url.split_once(':').unwrap();
            assert!(
                scheme != "https"
                    || rest.contains(&format!("@{API_HOST}/"))
                    || rest.starts_with(&format!("//{API_HOST}:")),
                "{url} never reached the attacker's server, so its refusal proves nothing"
            );
        }
    }
}
