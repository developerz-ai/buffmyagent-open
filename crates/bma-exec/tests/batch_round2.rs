//! `exec.batch` after review round 2: a step whose work was cancelled while it waited never
//! reaches the upstream (R2-6), and a resend whose fill source was too large to keep is answered
//! at once, never left pending forever (R2-7).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod batch_support;
mod exec_support;
mod pool_support;

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use batch_support::{batch, call, named, network, ok, run, step};
use bma_exec::work::Cancel;
use bma_exec::{Outcome, Status};
use bma_types::{Code, OrgId};
use exec_support::{ORG, executor};
use serde_json::{Value, json};
use support::{BOUND_IP, Net, Pki, Server, broker, chunked};

const KEPT: &str = "0192f0c0-6666-7000-8000-00000000000a";
const REVOKED: &str = "0192f0c0-6666-7000-8000-00000000000b";

fn under(grant: &str, path: &str) -> Value {
    let mut exec = call(path);
    exec["actor"]["grant"] = json!(grant);
    exec
}

/// Resolves once `ready` holds; the minute only guards a broken build.
async fn until(ready: impl Fn() -> bool) {
    let waited = async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), waited)
        .await
        .expect("the event never happened");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_step_cancelled_before_it_starts_never_reaches_the_server() {
    let (broker, server) = network(Duration::from_millis(300)).await;
    let exec = Arc::new(executor(broker, "replica-a"));
    let revoke = Cancel {
        org: OrgId::from_str(ORG).unwrap(),
        actor: None,
        grant: Some(REVOKED.into()),
        membership: None,
    };
    // A ready worker and a fired stop at once: the stop must win every time. `a`'s answer is
    // held until the stop has fired, so `b` cannot start first on a slow runner.
    for round in 0..16 {
        let held = server.hold().await;
        let steps = vec![
            step("a", &[], under(KEPT, &format!("/v1/a{round}"))),
            step("b", &["a"], under(REVOKED, &format!("/v1/b{round}"))),
        ];
        let running = {
            let exec = exec.clone();
            tokio::spawn(async move { run(&exec, &batch(steps)).await })
        };
        until(|| server.requests() == round + 1).await;
        assert_eq!(
            exec.cancel(&revoke).unwrap(),
            1,
            "round {round}: b waits on a"
        );
        drop(held);
        let result = running.await.unwrap();
        assert!(ok(named(&result, "a")), "round {round}");
        let b = named(&result, "b").result.as_ref().unwrap();
        assert_eq!(b.code, Some(Code::SecretNotGranted), "round {round}: {b:?}");
        assert!(
            !server.paths().iter().any(|path| path.starts_with("/v1/b")),
            "round {round}: a cancelled step went out"
        );
    }
}

#[tokio::test]
async fn a_resend_whose_fill_source_was_not_kept_answers_at_once() {
    // `a` answers 100 KiB of JSON, after a pause past the batch's deadline.
    let big = json!({ "id": "42", "pad": "x".repeat(100 * 1024) }).to_string();
    let pki = Pki::new();
    let server = Server::start(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Arc::new(move |_| {
            let mut parts = chunked(
                200,
                &[("content-type", "application/json")],
                &[big.as_bytes()],
            );
            parts.insert(1, Vec::new());
            parts
        }),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    let exec = executor(broker(&net, &pki), "replica-a");
    let mut source = call("/v1/a");
    source["limits"] = json!({ "inline_bytes": 128 * 1024 });
    let mut filled = step("b", &["a"], call("/v1/users/x"));
    filled["fills"] = json!([{ "at": "/request/url/path/2", "from": "a", "pointer": "/id" }]);
    let mut first = batch(vec![step("a", &[], source), filled]);
    first["deadline_ms"] = json!(500);
    let result = run(&exec, &first).await;
    assert!(ok(named(&result, "a")), "{result:?}");
    assert_eq!(named(&result, "b").meta.reason.as_deref(), Some("deadline"));
    let again = run(&exec, &first).await;
    assert_eq!(named(&again, "a").meta.reason.as_deref(), Some("recorded"));
    let b = named(&again, "b");
    assert_eq!(b.outcome, Outcome::Done);
    let refused = b.result.as_ref().unwrap();
    assert_eq!(refused.status, Status::Refused);
    assert_eq!(
        refused.cause.as_deref(),
        Some("fill source not kept"),
        "{b:?}"
    );
    assert_ne!(
        b.meta.reason.as_deref(),
        Some("not_sent"),
        "never pending forever"
    );
    assert!(again.resume.is_none(), "{again:?}");
    assert_eq!(server.requests().len(), 1);
}
