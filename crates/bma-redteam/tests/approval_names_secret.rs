//! The canonical request names every secret a call uses, by item and version (104/02): an
//! approval releases the call through the secret it was given for, at the version it was given
//! for. For every kind that uses one: `http`, `mcp_http`, `sql` and `s3_presign`.
//!
//! Expected: a call through another secret, or another version, is another request:
//! `X_HELPER_APPROVAL_REFUSED`, `hash_mismatch`, and nothing is sent. The call as approved runs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_canon::CanonicalRequest;
use bma_redteam::testing::*;
use bma_vault::Injection;
use bma_vault::managed::{ManagedAddress, ManagedPlain};
use serde_json::{Value, json};

mod approval_names_secret {
    use super::*;

    const API: &str = "https://api.example.com/v1/items";
    const DB_HOST: &str = "db.example.com";
    const STATEMENT: &str = "DROP TABLE accounts";

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Kind {
        Http,
        Mcp,
        Sql,
        Link,
    }

    /// A made-up value of the shape `kind` needs, bound to its host, under `approver`'s gate.
    fn entered(two: &TwoReplicas, kind: Kind, approver: &Approver, n: u32) -> ManagedPlain {
        let words = format!("canary-secret-names-{n:04}");
        let value = match kind {
            Kind::Http | Kind::Mcp => words,
            Kind::Sql => json!({ "user": "app", "password": words }).to_string(),
            Kind::Link => {
                json!({ "access_key_id": "AKIDEXAMPLE", "secret_access_key": words }).to_string()
            }
        };
        let mut plain = plain(value.as_bytes(), two.now());
        plain.signed_gates = Some(approver.gates(&["destroy_data"]));
        if kind == Kind::Sql {
            plain.binding.hosts = vec![DB_HOST.into()];
            plain.binding.ports = vec![5432];
            plain.binding.database = Some("app".into());
            plain.inject = Injection::SqlPassword;
        }
        if kind == Kind::Link {
            plain.inject = Injection::AwsSigv4 {
                region: "us-east-1".into(),
                service: "s3".into(),
            };
        }
        plain
    }

    /// Call `n` of `kind` through the secret at `at`.
    fn call(two: &TwoReplicas, kind: Kind, n: u64, at: ManagedAddress, envelope: &[u8]) -> Value {
        let mut call = managed_exec(n, two.now(), at, envelope, "POST", API);
        match kind {
            Kind::Http => {}
            Kind::Mcp => call["connection"]["kind"] = json!("mcp_http"),
            Kind::Sql => {
                call["connection"]["kind"] = json!("sql");
                call["connection"]["hosts"] = json!([DB_HOST]);
                call["connection"]["ports"] = json!([5432]);
                call["request"] = json!({ "dialect": "postgres", "sql": STATEMENT });
            }
            Kind::Link => {
                call["connection"]["kind"] = json!("s3_presign");
                call["connection"]["s3"] = json!({
                    "endpoint": "api.example.com", "bucket": "files", "path_style": true
                });
                call["request"] = json!({
                    "method": "GET", "bucket": "files", "key": "a.txt", "minutes": 10
                });
            }
        }
        call
    }

    /// The canonical request of `call`, as the person is shown it.
    fn shown(kind: Kind, call: &Value) -> CanonicalRequest {
        let context = context_of(call, None);
        let http =
            |method: &str, url: &str| bma_canon::http_request(&context, method, url, &[], b"");
        match kind {
            Kind::Http | Kind::Mcp => http("POST", API),
            Kind::Sql => {
                let url = "postgres://db.example.com:5432/app";
                bma_canon::sql_request(&context, url, STATEMENT, &[], None)
            }
            Kind::Link => http(
                "GET",
                "https://api.example.com/files/a.txt?X-Amz-Expires=600",
            ),
        }
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_approval_releases_the_call_through_the_secret_it_names() {
        for kind in [Kind::Http, Kind::Mcp, Kind::Sql, Kind::Link] {
            let two = TwoReplicas::new();
            let api = two
                .upstream("api.example.com", BOUND_IP, |_| {
                    reply(200, &[("content-type", "application/json")], b"{}")
                })
                .await;
            // A loopback answer: a statement that passes the gate stops at the address screen.
            two.net.answer(DB_HOST, &[&["127.0.0.1"]]);
            let approver = Approver::new(3);
            let (first, other, next) = (address(1, 7, 1), address(1, 8, 1), address(1, 7, 2));
            let mut sealed = Vec::new();
            for (n, at) in (1..).zip([first, other]) {
                let entered = entered(&two, kind, &approver, n);
                sealed.push((at, two.seal_active(&two.a, at, &entered).await.envelope));
            }
            let approved = call(&two, kind, 1, sealed[0].0, &sealed[0].1);
            let proof = proof_of(&approver, &shown(kind, &approved));

            // The same call, bound to the same host by the same approver, through another secret.
            let mut swapped = call(&two, kind, 1, sealed[1].0, &sealed[1].1);
            swapped["approval"] = proof.clone();
            let refused = two.b.exec(&swapped).await;
            assert_eq!(
                refused["code"], "X_HELPER_APPROVAL_REFUSED",
                "{kind:?}: {refused}"
            );
            assert_eq!(refused["cause"], "hash_mismatch", "{kind:?}: {refused}");

            // As approved, it runs (a statement gets as far as the database's address).
            let mut good = approved.clone();
            good["approval"] = proof;
            let result = two.a.exec(&good).await;
            if kind == Kind::Sql {
                assert_eq!(result["code"], "X_HOST_PRIVATE_ADDRESS", "{result}");
            } else {
                assert_eq!(result["status"], "ok", "{kind:?}: {result}");
            }

            // The next version of the same secret is another request too.
            let proof = proof_of(
                &approver,
                &shown(kind, &call(&two, kind, 2, first, &sealed[0].1)),
            );
            let entered = entered(&two, kind, &approver, 3);
            let rotated = two.seal_active(&two.a, next, &entered).await.envelope;
            let mut newer = call(&two, kind, 2, next, &rotated);
            newer["approval"] = proof;
            let refused = two.a.exec(&newer).await;
            assert_eq!(refused["cause"], "hash_mismatch", "{kind:?}: {refused}");
            let sent = if matches!(kind, Kind::Http | Kind::Mcp) {
                1
            } else {
                0
            };
            let sent_on = api
                .requests()
                .iter()
                .filter(|r| r.header("authorization").is_some())
                .count();
            assert_eq!(sent_on, sent, "{kind:?}");
        }
    }
}
