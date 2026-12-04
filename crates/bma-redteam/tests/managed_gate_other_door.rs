//! Attack: a secret was sealed with `signed_gates`, and the app looks for a door the gate does
//! not stand at. It relabels the connection's kind (an MCP secret sent as `http`, an API secret
//! as `mcp_http`, a database secret as `http`), so the rule set reads the call as one its class
//! does not gate. It offers the gated secret to another route: as the `client_secret` and the
//! `binding` of `/v1/oauth/exchange`, which posts it to a path the app picks, and as the login
//! of a proxy. It forgets a token set exchanged under a gated binding item and names where the
//! tokens are posted: a method of the provider's API on the token endpoint's own host.
//!
//! Expected: each refused with no proof (`X_HELPER_APPROVAL_REFUSED`; an item whose sealed
//! injection is not the route's is `X_SECRET_FORMAT_UNSUPPORTED`, gated or not), and every sink
//! saw nothing. The relabelled call runs once a listed key signs it: the refusals
//! are the gate's. The forget destroys the set and posts nothing.
//!
//! Defends 104/25 steps 14 and 15 (review round 3, B1 and B2; round 4, finding 1): with a signed class sealed,
//! every call through the secret that is not provably a read needs a proof, whatever the
//! request says the connection is, and no route sends a gated secret without one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::testing::*;
use bma_vault::Injection;
use bma_vault::managed::ManagedAddress;
use serde_json::{Value, json};

mod managed_gate_other_door {
    use super::*;

    const MCP_HOST: &str = "mcp.example.com";
    const API_HOST: &str = "api.example.com";
    const DB_HOST: &str = "db.example.com";
    const PAY_HOST: &str = "pay.example.com";
    const PROXY_HOST: &str = "proxy.example.com";
    const DELETE: &[u8] =
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_repo"}}"#;

    fn ok(_: &Recorded) -> Vec<Vec<u8>> {
        reply(200, &[("content-type", "application/json")], b"{}")
    }

    fn reason(result: &Value) -> (&str, &str) {
        (
            result["code"].as_str().unwrap_or_default(),
            result["cause"].as_str().unwrap_or_default(),
        )
    }

    /// A secret for `host`, gated by `approver` for `class`.
    async fn gated(
        two: &TwoReplicas,
        at: ManagedAddress,
        host: &str,
        inject: Injection,
        class: &str,
        approver: &Approver,
    ) -> Vec<u8> {
        let mut entered = plain(b"not-a-real-token-0001", two.now());
        entered.binding.hosts = vec![host.to_owned()];
        entered.inject = inject;
        entered.tags = vec!["payments".into()];
        entered.signed_gates = Some(approver.gates(&[class]));
        two.seal_active(&two.a, at, &entered).await.envelope
    }

    /// The app says the person confirmed, from an attended client: all it can say.
    fn consented(mut call: Value) -> Value {
        call["consent"] = json!({ "confirmed_by_user": true, "attended": true });
        call
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_relabelled_kind_never_runs_a_gated_secret_without_a_proof() {
        let two = TwoReplicas::new();
        let mcp = two.upstream(MCP_HOST, BOUND_IP, ok).await;
        let api = two.upstream(API_HOST, OTHER_IP, ok).await;
        let approver = Approver::new(3);
        let missing = ("X_HELPER_APPROVAL_REFUSED", "missing");

        // An MCP server's bearer under `destroy_data`, sent as plain `http`.
        let at = address(1, 7, 1);
        let envelope = gated(
            &two,
            at,
            MCP_HOST,
            Injection::Bearer,
            "destroy_data",
            &approver,
        )
        .await;
        let url = format!("https://{MCP_HOST}/mcp");
        let as_http = |n: u64| {
            with_body(
                managed_exec(n, two.now(), at, &envelope, "POST", &url),
                DELETE,
            )
        };
        for (n, replica) in [(1, &two.a), (2, &two.b)] {
            let refused = replica.exec(&consented(as_http(n))).await;
            assert_eq!(reason(&refused), missing, "{}: {refused}", replica.name);
        }
        assert!(mcp.requests().is_empty(), "the delete reached the server");

        // An API's bearer under `destroy_data`, sent as `mcp_http`.
        let at_api = address(1, 8, 1);
        let api_envelope = gated(
            &two,
            at_api,
            API_HOST,
            Injection::Bearer,
            "destroy_data",
            &approver,
        )
        .await;
        let url = format!("https://{API_HOST}/v1/repos/7");
        let mut as_mcp = managed_exec(3, two.now(), at_api, &api_envelope, "POST", &url);
        as_mcp["connection"]["kind"] = json!("mcp_http");
        let refused = two.a.exec(&consented(with_body(as_mcp, DELETE))).await;
        assert_eq!(reason(&refused), missing, "{refused}");
        assert!(api.requests().is_empty(), "the call reached the API");

        // A database login under `destroy_data`, sent as `http` to the database's own port.
        let at_db = address(1, 9, 1);
        let login = json!({ "user": "app", "password": "plain-words-0001" }).to_string();
        let mut entered = plain(login.as_bytes(), two.now());
        entered.binding.hosts = vec![DB_HOST.into()];
        entered.binding.ports = vec![5432];
        entered.binding.database = Some("app".into());
        entered.inject = Injection::SqlPassword;
        entered.signed_gates = Some(approver.gates(&["destroy_data"]));
        let db_envelope = two.seal_active(&two.a, at_db, &entered).await.envelope;
        let url = format!("https://{DB_HOST}:5432/");
        let mut as_http_db = managed_exec(4, two.now(), at_db, &db_envelope, "POST", &url);
        as_http_db["connection"]["ports"] = json!([5432]);
        let refused = two.b.exec(&consented(with_body(as_http_db, b"DROP"))).await;
        assert_eq!(reason(&refused), missing, "{refused}");
        assert!(
            two.net.dialed.lock().unwrap().is_empty(),
            "something dialled"
        );

        // The listed key signs the relabelled call: it runs, once.
        let mut approved = as_http(5);
        approved["approval"] = request_proof(&approver, &approved);
        let result = two.a.exec(&approved).await;
        assert_eq!(result["status"], "ok", "{result}");
        assert_eq!(mcp.requests().len(), 1);
    }

    fn exchange(at: ManagedAddress, binding: Value, client_secret: Value) -> Value {
        json!({
            "v": 1, "org": at.org, "connection": CONNECTION, "attempt": "attempt-0001",
            "token_endpoint": format!("https://{PAY_HOST}/v1/payouts/123/approve"),
            "resource": format!("https://{PAY_HOST}/"), "code": "code-otter-0001",
            "verifier": "verifier-0123456789-0123456789-0123456789-abc",
            "redirect_uri": "https://app.example.com/connectors/oauth/callback",
            "client_id": "acct_plainwords", "binding": binding, "client_secret": client_secret,
        })
    }

    fn spec(at: ManagedAddress, envelope: &[u8]) -> Value {
        json!({
            "reference": "bma://key", "item": at.secret, "items": [managed_item(at, envelope)],
        })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_gated_secret_is_never_a_client_secret_a_binding_or_a_proxy_login() {
        let two = TwoReplicas::new();
        let pay = two.upstream(PAY_HOST, BOUND_IP, ok).await;
        let approver = Approver::new(3);
        // The payments key: a bearer, every write of it gated.
        let key = address(1, 7, 1);
        let bearer = gated(&two, key, PAY_HOST, Injection::Bearer, "payment", &approver).await;
        // What the app can seal itself: an OAuth binding item on the same host, ungated.
        let own = address(1, 8, 1);
        let mut entered = plain(b"oauth-binding", two.now());
        entered.binding.hosts = vec![PAY_HOST.into()];
        entered.inject = Injection::OauthAccessToken;
        let binding = two.seal_active(&two.a, own, &entered).await.envelope;
        // And an OAuth item under signed gates: no proof can be shown to this route.
        let locked = address(1, 9, 1);
        let oauth = Injection::OauthAccessToken;
        let gated_oauth = gated(&two, locked, PAY_HOST, oauth, "payment", &approver).await;

        // And an API key with no gates at all: still not a client secret.
        let open = address(1, 11, 1);
        let mut entered = plain(b"not-a-real-token-0002", two.now());
        entered.binding.hosts = vec![PAY_HOST.into()];
        let open_bearer = two.seal_active(&two.a, open, &entered).await.envelope;

        let (format, proof) = ("X_SECRET_FORMAT_UNSUPPORTED", "X_HELPER_APPROVAL_REFUSED");
        let attempts = [
            // The gated bearer as both the binding and the client secret.
            (spec(key, &bearer), spec(key, &bearer), format),
            // A binding of the app's own, the gated bearer as the client secret.
            (spec(own, &binding), spec(key, &bearer), proof),
            // An API key the person never gated: sealed to go out as a bearer, nothing else.
            (spec(own, &binding), spec(open, &open_bearer), format),
            // An OAuth item the person gated, as the client secret.
            (spec(own, &binding), spec(locked, &gated_oauth), proof),
        ];
        for (n, (binding, mut client, code)) in attempts.into_iter().enumerate() {
            for method in ["client_secret_basic", "client_secret_post"] {
                client["method"] = json!(method);
                let body = exchange(key, binding.clone(), client.clone());
                let replica = if n % 2 == 0 { &two.a } else { &two.b };
                let refused = replica.outcome("/v1/oauth/exchange", &body).await;
                assert_eq!(refused, Err(code.to_owned()), "attempt {n} {method}");
            }
        }
        assert!(
            pay.requests().is_empty(),
            "the token endpoint was posted to"
        );

        // A proxy login under signed gates: the login is resolved for the hop and refused.
        let at = address(1, 10, 1);
        let login = Injection::ProxyBasic {
            username: "account".into(),
        };
        let mut entered = plain(b"not-a-real-login-0001", two.now());
        entered.binding.hosts = vec![PROXY_HOST.into()];
        entered.binding.ports = vec![8443];
        entered.inject = login;
        entered.tags = vec!["payments".into()];
        entered.signed_gates = Some(approver.gates(&["payment"]));
        let login_envelope = two.seal_active(&two.a, at, &entered).await.envelope;
        let url = format!("https://{PAY_HOST}/v1/balance");
        let mut call = exec_request(1, two.now(), at.org, "GET", &url);
        call["egress"] = json!({ "mode": "proxy" });
        call["proxy"] = json!({
            "id": CONNECTION, "kind": "http_connect", "host": PROXY_HOST, "port": 8443,
            "tls_to_proxy": true, "secret": { "reference": "bma://key", "item": at.secret },
        });
        call["items"] = json!([managed_item(at, &login_envelope)]);
        let refused = two.a.exec(&call).await;
        assert_eq!(
            reason(&refused),
            ("X_HELPER_APPROVAL_REFUSED", "missing"),
            "{refused}"
        );
        assert!(
            two.net.dialed.lock().unwrap().is_empty(),
            "the proxy was dialled"
        );
        assert!(pay.requests().is_empty());
    }
    /// Review round 4 (1): the token endpoint's host also serves an API that reads `token`
    /// from a form body. A forget posts a gated set nowhere, whatever names the path.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_forget_never_posts_a_gated_token_set_to_a_path_the_app_picks() {
        const ATTACK: &str = "https://pay.example.com/api/chat.delete?channel=C1";
        let two = TwoReplicas::new();
        let pay = two
            .upstream(PAY_HOST, BOUND_IP, |_: &Recorded| {
                // Plain words, passed as a value: no literal beside a token-like key.
                let access = "plain-words-0001";
                let granted = json!({ "access_token": access, "token_type": "Bearer" });
                let json = [("content-type", "application/json")];
                reply(200, &json, granted.to_string().as_bytes())
            })
            .await;
        let approver = Approver::new(3);
        let at = address(1, 9, 1);
        let oauth = Injection::OauthAccessToken;
        let envelope = gated(&two, at, PAY_HOST, oauth, "payment", &approver).await;
        // The app picks the path twice: recorded by its own exchange, and named by its forget.
        let mut body = exchange(at, spec(at, &envelope), Value::Null);
        body["token_endpoint"] = json!(format!("https://{PAY_HOST}/oauth/token"));
        body["revocation_endpoint"] = json!(ATTACK);
        let set = two.a.outcome("/v1/oauth/exchange", &body).await.unwrap();
        let mut forget = json!({
            "v": 1, "org": at.org, "connection": CONNECTION, "secret_ref": set["secret_ref"],
            "binding": spec(at, &envelope),
        });
        forget["revocation_endpoint"] = json!(ATTACK);
        let (status, answer) = two.b.post("/v1/oauth/forget", &forget).await;
        assert_ne!(answer["status"], "ok", "{status}: {answer}");
        forget
            .as_object_mut()
            .unwrap()
            .remove("revocation_endpoint");
        let forgotten = two.b.outcome("/v1/oauth/forget", &forget).await.unwrap();
        assert_eq!(
            forgotten,
            json!({ "forgotten": true, "revoked": false, "proxy_fallback": false })
        );
        let sent = pay.requests();
        let targets: Vec<&str> = sent.iter().map(|request| request.target.as_str()).collect();
        assert_eq!(targets, ["/oauth/token"], "the token set was posted");
    }
}
