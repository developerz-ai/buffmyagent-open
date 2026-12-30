//! No attack but the ordinary day: every kind of call works, and somebody then reads all there is to
//! read. An `http` and an `mcp_http` call, a sign-in with its refresh and its end, and a value read
//! from 1Password and from Bitwarden (fakes of their tools), each with a secret of its own.
//!
//! Expected: each secret is in the requests of the one server it is for, in the place it belongs, and
//! nowhere else: not in another server's requests, not in an answer, not in a log line at `TRACE`, not
//! in the metrics and not in the key store's objects.
//!
//! A call to a database is the same promise in `bma-exec`'s `sql_pg`, `sql_mysql` and
//! `log_capture_sql`; what the helper leaves on disk is `bma-helper`'s `no_secret_on_disk`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(unix)]
#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;
#[cfg(unix)]
#[path = "../../bma-resolve/tests/fake_cli/mod.rs"]
mod fake_cli;
#[path = "../../bma-broker/tests/log_support/mod.rs"]
mod log_support;

use axum::body::Body;
use bma_keysvc::KeyService;
use bma_redteam::canary::find;
use bma_redteam::testing::*;
use bma_sidecar::metrics_router;
use bma_vault::Injection;
use http::Request;
use serde_json::{Value, json};

#[cfg(unix)]
use {
    bma_exec::{AllowAll, Executor, MemoryApprovals, MemoryHandles, Parts},
    bma_redteam::testing::support::broker,
    bma_resolve::{BwRegion, BwSource, bw, locate},
    bma_vault::{Content, ExternalRef, ExternalSource},
    exec_support::{
        FixedClock, NOW, TestKeyring, bytes, http_request, item_id, sealed_content, sealed_value,
    },
    fake_cli::{Dir, fake_op, op_token},
    std::sync::Arc,
};

mod no_secret_anywhere {
    use super::*;

    const KEY: &str = "canary-of-the-http-call-0001";
    const TOOL: &str = "canary-of-the-mcp-call-0002";
    const CODE: &str = "canary-code-of-the-sign-in-0003";
    const VERIFIER: &str = "canary-verifier-0123456789-0123456789-0123456789-0004";
    const ACCESS: [&str; 2] = ["canary-access-token-0005", "canary-access-token-0006"];
    const REFRESH: [&str; 2] = ["canary-refresh-token-0007", "canary-refresh-token-0008"];
    #[cfg(unix)]
    const HELD: [&str; 2] = [
        "canary-held-by-1password-0009",
        "canary-held-by-bitwarden-0010",
    ];
    #[cfg(unix)]
    const BW_TOKEN: &str = "0.canary-token-of-bitwarden-0011";

    /// Everything somebody could read, by where it was.
    #[derive(Default)]
    struct Read(Vec<(String, Vec<u8>)>);

    impl Read {
        fn add(&mut self, place: &str, bytes: impl Into<Vec<u8>>) {
            self.0.push((place.to_owned(), bytes.into()));
        }

        fn is_free_of(&self, secrets: &[&str]) {
            for (place, bytes) in &self.0 {
                assert!(!bytes.is_empty(), "{place}: nothing was read");
                for secret in secrets {
                    let found = find(bytes, secret.as_bytes());
                    assert_eq!(found, None, "{secret} in {place}");
                }
            }
        }
    }

    /// What each request of `server` carries of `secrets` in its credential's header and its body.
    /// Fails for one anywhere else in it.
    fn heard(server: &Server, secrets: &[&str]) -> Vec<Vec<String>> {
        let heard_in = |request: Recorded| {
            let (belongs, rest): (Vec<_>, Vec<_>) =
                (request.headers.iter()).partition(|(name, _)| name == "authorization");
            let rest = format!("{} {} {rest:?}", request.method, request.target);
            let carried = [format!("{belongs:?}").as_bytes(), &request.body].concat();
            let here = secrets.iter().filter(|secret| {
                let elsewhere = find(rest.as_bytes(), secret.as_bytes());
                assert_eq!(elsewhere, None, "{rest}");
                find(&carried, secret.as_bytes()).is_some()
            });
            here.map(|secret| (*secret).to_owned()).collect()
        };
        server.requests().into_iter().map(heard_in).collect()
    }

    fn ok(_: &Recorded) -> Vec<Vec<u8>> {
        reply(200, &[("content-type", "application/json")], b"{}")
    }

    /// Trades the code for the first pair of tokens, a refresh token for the second.
    fn token(request: &Recorded) -> Vec<Vec<u8>> {
        let posted = String::from_utf8_lossy(&request.body).into_owned();
        let pair = usize::from(posted.contains("grant_type=refresh_token"));
        let set = json!({
            "access_token": ACCESS[pair], "token_type": "Bearer", "expires_in": 3600,
            "refresh_token": REFRESH[pair],
        });
        reply(
            200,
            &[("content-type", "application/json")],
            set.to_string().as_bytes(),
        )
    }

    async fn asked(on: &Sidecar, path: &str, body: &Value, read: &mut Read) -> Value {
        let raw = bma_redteam::answers::send_raw(on, "POST", path, body.to_string().into()).await;
        read.add(&format!("the answer of {path}"), raw.1.clone());
        let answer: Value = serde_json::from_slice(&raw.1).unwrap();
        assert_eq!(answer["status"], "ok", "{path}: {answer}");
        answer
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn each_secret_is_heard_by_its_own_server_and_by_nobody_else() {
        let log = log_support::record();
        let mut read = Read::default();
        let two = TwoReplicas::new();
        let api = two.upstream("api.example.com", BOUND_IP, ok).await;
        let mcp = two.upstream("mcp.example.com", OTHER_IP, ok).await;
        let auth = two.upstream("auth.example.com", THIRD_IP, token).await;
        let list = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

        // Two keys, each on its own host.
        for (n, host, value, kind) in [
            (1, "api.example.com", KEY, "http"),
            (2, "mcp.example.com", TOOL, "mcp_http"),
        ] {
            let at = address(1, u128::from(n), 1);
            let mut entered = plain(value.as_bytes(), two.now());
            entered.binding.hosts = vec![host.into()];
            let sealed = two.seal_active(&two.a, at, &entered).await.envelope;
            let url = format!("https://{host}/v1");
            let mut call = managed_exec(n, two.now(), at, &sealed, "POST", &url);
            call["connection"]["kind"] = json!(kind);
            if kind == "mcp_http" {
                call["request"]["headers"] = json!([["authorization", "Bearer bma://key"]]);
            }
            asked(&two.a, "/v1/exec", &with_body(call, list), &mut read).await;
        }

        // A sign-in, a call with its token, a refresh, another call, and its end.
        let at = address(1, 30, 1);
        let mut entered = plain(b"oauth-binding", two.now());
        entered.binding.hosts = vec!["auth.example.com".into(), "mcp.example.com".into()];
        entered.inject = Injection::OauthAccessToken;
        let sealed = two.seal_active(&two.a, at, &entered).await.envelope;
        let binding = json!({
            "reference": "bma://oauth-binding", "item": at.secret,
            "items": [managed_item(at, &sealed)],
        });
        let exchange = json!({
            "v": 1, "org": at.org, "connection": CONNECTION, "attempt": "attempt-0001",
            "token_endpoint": "https://auth.example.com/token",
            "revocation_endpoint": "https://auth.example.com/revoke",
            "resource": "https://mcp.example.com/mcp", "code": CODE, "verifier": VERIFIER,
            "redirect_uri": "https://app.example.com/connectors/oauth/callback",
            "client_id": "https://app.example.com/oauth/client-metadata.json",
            "binding": binding,
        });
        let set = asked(&two.a, "/v1/oauth/exchange", &exchange, &mut read).await;
        let set = &set["result"]["secret_ref"];
        let by_ref = json!({
            "v": 1, "org": at.org, "connection": CONNECTION, "secret_ref": set, "binding": binding,
        });
        for n in [3, 4] {
            let url = "https://mcp.example.com/mcp";
            let mut call = managed_exec(n, two.now(), at, &sealed, "POST", url);
            call["connection"]["kind"] = json!("mcp_http");
            call["connection"]["secret"]["reference"] = set.clone();
            let bearer = format!("Bearer {}", set.as_str().unwrap());
            call["request"]["headers"] = json!([["authorization", bearer]]);
            asked(&two.b, "/v1/exec", &with_body(call, list), &mut read).await;
            if n == 3 {
                asked(&two.b, "/v1/oauth/refresh", &by_ref, &mut read).await;
            }
        }
        // All that rests in the key store while the set is alive.
        for name in bma_redteam::key_store::names(&two.a, "") {
            let object = bma_keysvc::ObjectName::new(&name).unwrap();
            let object = KeyService::get(two.a.keys.as_ref(), &object)
                .unwrap()
                .unwrap();
            read.add(&format!("the key store's {name}"), object.bytes);
        }
        asked(&two.a, "/v1/oauth/forget", &by_ref, &mut read).await;
        for replica in [&two.a, &two.b] {
            let scrape = Request::get("/metrics").body(Body::empty()).unwrap();
            let router = metrics_router(replica.state.clone());
            let answer = tower::ServiceExt::oneshot(router, scrape).await.unwrap();
            let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
            read.add("the metrics", body.unwrap());
        }
        let secrets = [
            KEY, TOOL, CODE, VERIFIER, ACCESS[0], ACCESS[1], REFRESH[0], REFRESH[1],
        ];
        assert_eq!(heard(&api, &secrets), [[KEY]]);
        assert_eq!(heard(&mcp, &secrets), [[TOOL], [ACCESS[0]], [ACCESS[1]]]);
        let posted = [vec![CODE, VERIFIER], vec![REFRESH[0]], vec![REFRESH[1]]];
        assert_eq!(heard(&auth, &secrets), posted);

        tracing::info!("every call was answered");
        read.add("the log", log.bytes());
        read.is_free_of(&secrets);
    }

    /// The two managers, their tools as scripts that answer a value to whoever has the token.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_value_from_a_password_manager_is_heard_by_its_server_alone() {
        use ExternalSource::{Bw, Op};
        const PROJECT: &str = "0192f0c0-aaaa-7000-8000-000000000001";
        const OP_PATH: &str = "agents/example/credential";
        let log = log_support::record();
        let (net, pki) = (Arc::new(Net::default()), Pki::new());
        let config = pki.server(&["api.example.com"], &[b"http/1.1"]);
        let api = Server::start(config, Arc::new(ok)).await;
        net.answer("api.example.com", &[&[BOUND_IP]])
            .route(BOUND_IP, api.addr);
        let (op_dir, bw_dir) = (Dir::new("anywhere-op"), Dir::new("anywhere-bw"));
        let op_token = op_token();
        let op = format!(
            "[ \"$OP_SERVICE_ACCOUNT_TOKEN\" ] && printf '%s' '{}'",
            HELD[0]
        );
        let id = "0192f0c0-bbbb-7000-8000-000000000001";
        let entry = json!({
            "object": "secret", "id": id, "organizationId": PROJECT, "projectId": PROJECT,
            "key": "db", "value": HELD[1], "note": "", "creationDate": "2026-12-02T00:00:00Z",
            "revisionDate": "2026-12-02T00:00:00Z",
        });
        std::fs::write(bw_dir.file("get.json"), entry.to_string()).unwrap();
        std::fs::write(bw_dir.file("list.json"), format!("[{entry}]")).unwrap();
        let bws = r#"case "$1" in --version) echo 'bws 1.0.0'; exit 0;; esac
[ "$1" = "--server-url" ] && shift 2
[ "$BWS_ACCESS_TOKEN" ] && /bin/cat "$D/$2.json""#;
        let bws = bw_dir.script("bws", bws);
        let bws = locate(&[bws], bw::MAJOR, &bw_dir.scratch()).unwrap();
        let exec = Executor::new(Parts {
            broker: broker(&net, &pki),
            keyring: Arc::new(TestKeyring),
            op: Some(Arc::new(fake_op(&op_dir, &op))),
            bw: Some(Arc::new(
                BwSource::new(bws, BwRegion::Us, FixedClock(NOW)).unwrap(),
            )),
            clock: Arc::new(FixedClock(NOW)),
            handles: Arc::new(MemoryHandles::new()),
            gate: Arc::new(AllowAll),
            approvals: Arc::new(MemoryApprovals::default()),
            replica: "replica-a".into(),
        });
        let mut read = Read::default();
        let op_hosts = ["my.1password.com"];
        let bw_hosts = ["api.bitwarden.com", "identity.bitwarden.com"];
        let bw_path = format!("{PROJECT}/db/value");
        for (source, scheme, path, token, hosts) in [
            (Op, "op", OP_PATH, &*op_token, &op_hosts[..]),
            (Bw, "bw", &bw_path, BW_TOKEN, &bw_hosts),
        ] {
            let (adapter, item) = (item_id(0x20), item_id(0x21));
            let place = Content::External(ExternalRef {
                source,
                path: path.into(),
                adapter_item: adapter,
            });
            let mut call = http_request("https://api.example.com/v1", &[]);
            call["connection"]["secret"] = json!({
                "reference": format!("{scheme}://{path}"), "item": item.to_string(),
                "fallback": [], "revoked": false, "expires_at": null
            });
            call["items"] = json!([
                sealed_value(adapter, token.as_bytes(), hosts, Injection::Bearer),
                sealed_content(item, 1, place, &["api.example.com"], Injection::Bearer),
            ]);
            let result = exec.run_json(&bytes(&call)).await;
            assert!(result.code.is_none(), "{scheme}: {result:?}");
            read.add(scheme, serde_json::to_vec(&result).unwrap());
        }
        let secrets = [HELD[0], HELD[1], BW_TOKEN, &op_token];
        assert_eq!(heard(&api, &secrets), [[HELD[0]], [HELD[1]]]);
        tracing::info!("both calls were answered");
        read.add("the log", log.bytes());
        read.is_free_of(&secrets);
    }
}
