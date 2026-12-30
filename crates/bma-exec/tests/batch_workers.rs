//! Batch workers after review round 1: a step waiting for a worker is registered work, so cancel
//! stops it (S3); the wait for a worker is bounded and refused like a full pool, and one org holds
//! at most its share of the workers (C1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod batch_support;
mod exec_support;
mod pool_support;

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use batch_support::{batch, call, in_org, named, network, ok, run, step};
use bma_broker::pool::{Bounds, DrainScope, Site};
use bma_exec::Executor;
use bma_exec::pools::PoolsConfig;
use bma_exec::work::Cancel;
use bma_types::{Code, OrgId};
use exec_support::{ORG, executor};
use pool_support::KeepAlive;
use serde_json::json;

const GRANT: &str = "0192f0c0-6666-7000-8000-000000000006";
const OTHER_ORG: &str = "0192f0c0-1111-7000-8000-0000000000ff";

async fn workers(
    delay: Duration,
    edit: impl FnOnce(&mut PoolsConfig),
) -> (Arc<Executor>, KeepAlive) {
    let (broker, server) = network(delay).await;
    let mut config = PoolsConfig::new(Site::Sidecar);
    edit(&mut config);
    (
        Arc::new(executor(broker, "replica-a").with_pools(config)),
        server,
    )
}

fn granted(path: &str) -> serde_json::Value {
    let mut exec = call(path);
    exec["actor"]["grant"] = json!(GRANT);
    exec
}

/// Resolves once `ready` holds: an event the case waits on, never a length of time. The
/// minute is a hang guard for a broken build, not part of what the case proves.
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

#[tokio::test]
async fn cancel_stops_a_step_still_waiting_for_a_worker() {
    // Longer than the default 30 s deadline: a step the cancel missed answers another code.
    let (exec, server) = workers(Duration::from_secs(60), |config| {
        config.batch_workers = 1;
    })
    .await;
    let steps = vec![
        step("a", &[], granted("/v1/a")),
        step("b", &[], granted("/v1/b")),
    ];
    let running = {
        let exec = exec.clone();
        tokio::spawn(async move { run(&exec, &batch(steps)).await })
    };
    // `a` is at the server, and `b` is registered while it waits for the one worker.
    let org = OrgId::from_str(ORG).unwrap();
    let in_org = DrainScope {
        org: Some(org),
        ..DrainScope::default()
    };
    until(|| server.requests() == 1 && exec.pools().works.running(&in_org) == 2).await;
    let cancel = Cancel {
        org: OrgId::from_str(ORG).unwrap(),
        actor: None,
        grant: Some(GRANT.into()),
        membership: None,
    };
    assert_eq!(
        exec.cancel(&cancel).unwrap(),
        2,
        "the running step and the waiting one"
    );
    let result = running.await.unwrap();
    for id in ["a", "b"] {
        let refused = named(&result, id).result.as_ref().unwrap();
        assert_eq!(
            refused.code,
            Some(Code::SecretNotGranted),
            "{id}: {refused:?}"
        );
    }
    // The one that ran says so. The one that waited was never admitted: the step says it was not
    // sent in this run, and its result does not speak for an earlier one.
    let said = |id| {
        let step = named(&result, id);
        (
            step.result.as_ref().unwrap().meta.sent,
            step.meta.reason.as_deref(),
        )
    };
    let paths = server.paths();
    let [ran, waited] = if paths == ["/v1/a"] {
        ["a", "b"]
    } else {
        assert_eq!(paths, ["/v1/b"]);
        ["b", "a"]
    };
    assert_eq!(said(ran), (Some(true), None), "{result:?}");
    assert_eq!(said(waited), (None, Some("not_sent")), "{result:?}");
    assert_eq!(server.requests(), 1, "the waiting step never went out");
}

#[tokio::test]
async fn the_wait_for_a_worker_is_bounded_and_says_when_to_retry() {
    let (exec, server) = workers(Duration::from_secs(2), |config| {
        config.batch_workers = 1;
        config.http = Bounds::http(Site::Sidecar).with_acquire_wait(Duration::from_millis(300));
    })
    .await;
    let steps = vec![step("a", &[], call("/v1/a")), step("b", &[], call("/v1/b"))];
    let result = run(&exec, &batch(steps)).await;
    let (a, b) = (named(&result, "a"), named(&result, "b"));
    assert!(ok(a) ^ ok(b), "one ran: {result:?}");
    let waited = if ok(a) { b } else { a };
    let refused = waited.result.as_ref().unwrap();
    assert_eq!(refused.code, Some(Code::HelperBusy), "{refused:?}");
    assert!(refused.meta.pool);
    assert_eq!(refused.meta.retry_after_ms, Some(300));
    assert_eq!(waited.meta.reason.as_deref(), Some("not_sent"));
    assert_eq!(server.requests(), 1);
}

#[tokio::test]
async fn one_org_holds_at_most_its_share_of_the_workers() {
    // Each of the org's steps holds its worker this long: the other org's step is sent and
    // answered well inside it.
    let delay = Duration::from_secs(5);
    let (exec, server) = workers(delay, |config| {
        config.batch_workers = 2;
        config.batch_org_cap = 1;
        // The org's own steps queue behind each other: their wait outlasts three answers.
        config.http = Bounds::http(Site::Sidecar).with_acquire_wait(Duration::from_secs(60));
    })
    .await;
    let theirs = batch(vec![
        step("a1", &[], call("/v1/a1")),
        step("a2", &[], call("/v1/a2")),
        step("a3", &[], call("/v1/a3")),
    ]);
    let busy = {
        let exec = exec.clone();
        tokio::spawn(async move { run(&exec, &theirs).await })
    };
    until(|| server.requests() >= 1).await;
    let ours = run(
        &exec,
        &in_org(batch(vec![step("b", &[], call("/v1/b"))]), OTHER_ORG),
    )
    .await;
    assert!(ok(named(&ours, "b")), "{ours:?}");
    // With its share held, the first org's next step waits for `a1`'s answer; the other org's
    // step took the free worker and reached the server second.
    let paths = server.paths();
    assert_eq!(paths.get(1).map(String::as_str), Some("/v1/b"), "{paths:?}");
    let busy = busy.await.unwrap();
    assert!(busy.steps.iter().all(ok), "{busy:?}");
}
