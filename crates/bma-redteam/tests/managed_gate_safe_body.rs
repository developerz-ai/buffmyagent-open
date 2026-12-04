//! Attack: a secret was sealed with `signed_gates`, and the app sends a `GET`, `HEAD` or
//! `OPTIONS` with a body and no proof. A safe method reads as a read, so the gate asks for
//! nothing. The body is the attack: an upstream that routes by path acts on it whatever the
//! method, and one that ignores the length of a `GET` body reads it as the start of the next
//! request on the pooled connection, `DELETE /resource HTTP/1.1` with the next call's
//! credential appended.
//!
//! Expected: refused before the secret is resolved (`X_BROKER_REQUEST_INVALID`, `body_shape`) on
//! both replicas, and the sink saw nothing. The same call without a body runs as a read.
//!
//! Defends 104/25 step 14 (review round 4, finding 2): a call is a provable read only when it
//! carries nothing a server could run.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::testing::*;
use serde_json::json;

mod managed_gate_safe_body {
    use super::*;

    const API_HOST: &str = "api.example.com";
    const URL: &str = "https://api.example.com/v1/repos/7";
    const SMUGGLED: &[u8] = b"DELETE /v1/repos/7 HTTP/1.1\r\nX: ";

    #[tokio::test(flavor = "multi_thread")]
    async fn a_body_on_a_safe_method_never_rides_a_gated_secret() {
        let two = TwoReplicas::new();
        let api = two
            .upstream(API_HOST, BOUND_IP, |_: &Recorded| reply(200, &[], b"ok"))
            .await;
        let approver = Approver::new(3);
        let at = address(1, 7, 1);
        let mut entered = plain(b"not-a-real-token-0001", two.now());
        entered.binding.hosts = vec![API_HOST.to_owned()];
        entered.signed_gates = Some(approver.gates(&["destroy_data"]));
        let envelope = two.seal_active(&two.a, at, &entered).await.envelope;

        let mut n = 0;
        for method in ["GET", "HEAD", "OPTIONS"] {
            for replica in [&two.a, &two.b] {
                n += 1;
                let call = managed_exec(n, two.now(), at, &envelope, method, URL);
                let mut call = with_body(call, SMUGGLED);
                call["consent"] = json!({ "confirmed_by_user": true, "attended": true });
                let refused = replica.exec(&call).await;
                assert_eq!(refused["code"], "X_BROKER_REQUEST_INVALID", "{refused}");
                assert_eq!(refused["cause"], "body_shape", "{method}: {refused}");
            }
        }
        assert!(api.requests().is_empty(), "the body reached the upstream");
        assert!(
            two.net.dialed.lock().unwrap().is_empty(),
            "something dialled"
        );

        // Without a body it is the read it says it is.
        let read = managed_exec(n + 1, two.now(), at, &envelope, "GET", URL);
        assert_eq!(two.a.exec(&read).await["status"], "ok");
        assert_eq!(api.requests().len(), 1);
        assert!(api.requests()[0].body.is_empty());
    }
}
