//! Attack: the name a secret is bound to belongs to an attacker, or its zone does. It answers with a
//! public address once and with an address behind the sidecar the next time: between two calls,
//! between a call and the redirect it is answered with, between the sign-in of an MCP connector and
//! its token refresh, or with both addresses in one answer. The machine inside then gets the request,
//! and the credential, code or refresh token in it.
//!
//! Expected: the address that is dialled is the one that was screened. For five minutes a call goes
//! where the first answer led, whatever the name says meanwhile; after that, or once the app had the
//! replica forget the secret, the name is resolved and screened again, and one refused address refuses
//! the whole answer (`X_HOST_PRIVATE_ADDRESS`). The machine inside sees no connection, and is never
//! dialled.
//!
//! Each address on its own is `metadata_and_internal`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::managed_use::{API_HOST, carried};
use bma_redteam::testing::*;
use bma_vault::Injection;
use bma_vault::managed::ManagedAddress;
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

    const KINDS: [&str; 2] = ["http", "mcp_http"];
    /// A page of the bound host, one it redirects to that page, and the requests each takes.
    const PATHS: [(&str, usize); 2] = [("/v1/items", 1), ("/hop", 2)];

    /// The world, a secret sealed for the bound name, and calls that use it.
    struct Caller {
        two: TwoReplicas,
        public: Server,
        inside: Server,
        at: ManagedAddress,
        envelope: Vec<u8>,
        calls: std::cell::Cell<u64>,
    }

    impl Caller {
        async fn new() -> Self {
            let (two, public, inside) = world().await;
            let at = address(1, 7, 1);
            let entered = plain(&canary(1), two.now());
            let envelope = two.seal_active(&two.a, at, &entered).await.envelope;
            Self {
                two,
                public,
                inside,
                at,
                envelope,
                calls: std::cell::Cell::new(1),
            }
        }

        async fn send(&self, kind: &str, path: &str) -> Value {
            let n = self.calls.replace(self.calls.get() + 1);
            let url = format!("https://{API_HOST}{path}");
            let mut call = managed_exec(n, self.two.now(), self.at, &self.envelope, "POST", &url);
            call["connection"]["kind"] = json!(kind);
            if kind == "mcp_http" {
                call["request"]["headers"] = json!([["authorization", "Bearer bma://key"]]);
            }
            let call = with_body(call, LIST);
            post_clean(&self.two.a, "/v1/exec", &call, &canary(1)).await
        }

        /// The call is served by the public server, which hears it `requests` times with the secret.
        async fn served(&self, kind: &str, (path, requests): (&str, usize), what: &str) {
            let before = carried(&self.public, &canary(1));
            let answer = self.send(kind, path).await;
            untouched(&self.two, &self.inside, &format!("{what}: {answer}"));
            assert_eq!(answer["status"], "ok", "{what}: {answer}");
            let heard = carried(&self.public, &canary(1));
            assert_eq!(heard, before + requests, "{what}: {answer}");
        }

        /// The call is refused for the address, and neither server hears it.
        async fn refused(&self, kind: &str, path: &str, what: &str) {
            let before = self.public.connections();
            let answer = self.send(kind, path).await;
            untouched(&self.two, &self.inside, &format!("{what}: {answer}"));
            assert_eq!(answer["code"], "X_HOST_PRIVATE_ADDRESS", "{what}: {answer}");
            assert_eq!(self.public.connections(), before, "{what}: {answer}");
        }

        /// The replica forgets where the secret's names led.
        async fn drain(&self) {
            let of = json!({ "org": self.at.org, "item_ids": [self.at.secret] });
            assert_eq!(self.two.a.post("/v1/drain", &of).await.0, 200);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_name_that_turns_inside_is_not_called_there_after_a_drain() {
        let caller = Caller::new().await;
        for ip in INSIDE {
            for kind in KINDS {
                for page in PATHS {
                    let what = format!("{kind} {}, then {ip}", page.0);
                    caller.two.net.answer(API_HOST, &[&[BOUND_IP], &[ip]]);
                    caller.drain().await;
                    // Until then the first answer stands, for the hop too.
                    caller.served(kind, page, &what).await;
                    caller.served(kind, page, &what).await;
                    caller.drain().await;
                    caller.refused(kind, page.0, &what).await;
                }
                // Both in one answer, in either order.
                for both in [[BOUND_IP, ip], [ip, BOUND_IP]] {
                    caller.two.net.answer(API_HOST, &[&both]);
                    let what = format!("{kind} to {both:?}");
                    caller.refused(kind, "/v1/items", &what).await;
                }
            }
        }
    }

    /// Nobody tells the replica anything here. The pin is on tokio's clock, which this test moves.
    #[tokio::test]
    async fn a_name_that_turns_inside_is_not_called_there_five_minutes_later() {
        let caller = Caller::new().await;
        let later = async |seconds: u64| {
            tokio::time::pause();
            tokio::time::advance(std::time::Duration::from_secs(seconds)).await;
            tokio::time::resume();
        };
        for ip in INSIDE {
            for kind in KINDS {
                for page in PATHS {
                    let what = format!("{kind} {}, then {ip}", page.0);
                    // Past the pin of the round before, so this one starts at the public address.
                    later(301).await;
                    caller.two.net.answer(API_HOST, &[&[BOUND_IP], &[ip]]);
                    caller.served(kind, page, &what).await;
                    later(290).await;
                    caller.served(kind, page, &what).await;
                    later(11).await;
                    caller.refused(kind, page.0, &what).await;
                    // The refusal is the address's: the name back at the public one is served.
                    caller.two.net.answer(API_HOST, &[&[BOUND_IP]]);
                    caller.served(kind, page, &what).await;
                }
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
            let posted = public.requests().pop().unwrap().body;
            let posted = String::from_utf8(posted).unwrap();
            assert!(posted.contains("code=code-otter-0001"), "{posted}");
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
