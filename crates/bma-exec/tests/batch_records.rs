//! The batch record after review round 1: keyed by org, project and id and bound to the batch's
//! content (S1); bounded in count, bytes, per-org share and time (C7); and a step refused before
//! anything was sent is never recorded as finished, so a resend retries it (M3).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod batch_support;
mod exec_support;
mod pool_support;

use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use batch_support::{batch, call, in_org, named, network, ok, run, step, world};
use bma_broker::pool::{ManualClock, Site};
use bma_exec::batch_record::{BatchRecords, RecordKey, RecordLimits};
use bma_exec::pools::PoolsConfig;
use bma_exec::{Outcome, Status, StepResult};
use bma_types::{Code, OrgId};
use exec_support::{NOW, ORG, PROJECT, bytes, executor, ulid};
use serde_json::json;

const OTHER_ORG: &str = "0192f0c0-1111-7000-8000-0000000000ff";

#[tokio::test]
async fn another_org_with_the_same_batch_id_never_gets_the_recorded_results() {
    let (exec, server) = world(Duration::ZERO).await;
    let first = batch(vec![step("a", &[], call("/v1/a"))]);
    assert!(ok(named(&run(&exec, &first).await, "a")));
    let mut theirs = in_org(first.clone(), OTHER_ORG);
    theirs["id"] = first["id"].clone();
    let result = run(&exec, &theirs).await;
    let a = named(&result, "a");
    assert_ne!(a.meta.reason.as_deref(), Some("recorded"), "{a:?}");
    assert_eq!(server.requests(), 2, "their own step ran");
}

#[tokio::test]
async fn a_different_batch_under_a_known_id_is_refused_never_resumed() {
    let (exec, server) = world(Duration::ZERO).await;
    let first = batch(vec![step("a", &[], call("/v1/a"))]);
    run(&exec, &first).await;
    let mut other = batch(vec![step("a", &[], call("/v1/other"))]);
    other["id"] = first["id"].clone();
    let refused = run(&exec, &other).await;
    assert_eq!(refused.code, Some(Code::BrokerRequestInvalid));
    assert_eq!(refused.cause.as_deref(), Some("resume"));
    assert!(refused.steps.is_empty());
    // The same batch again, with another deadline, still resumes.
    let mut again = first.clone();
    again["deadline_ms"] = json!(9000);
    let resumed = run(&exec, &again).await;
    assert_eq!(
        named(&resumed, "a").meta.reason.as_deref(),
        Some("recorded")
    );
    assert_eq!(server.requests(), 1);
}

fn key(org: &str, id: &str) -> RecordKey {
    RecordKey {
        org: OrgId::from_str(org).unwrap(),
        project: PROJECT.into(),
        id: id.into(),
    }
}

fn big_step(id: &str) -> StepResult {
    sized_step(id, 200 * 1024)
}

fn sized_step(id: &str, body: usize) -> StepResult {
    let mut result = bma_exec::ExecResult::ok("");
    result.body = Some(bma_exec::BodyResult::Inline {
        inline_b64: URL_SAFE_NO_PAD.encode(vec![b'x'; body]),
    });
    StepResult {
        id: id.into(),
        outcome: Outcome::Done,
        result: Some(result),
        decision: None,
        meta: Default::default(),
        session_tainted: false,
    }
}

#[test]
fn one_org_cannot_fill_the_record_and_records_are_short_lived() {
    let limits = RecordLimits {
        max_batches: 4,
        max_bytes: 1 << 20,
        retain_secs: 60,
    };
    let records = BatchRecords::new(limits);
    // Org A's share is a tenth, at least one: its older idle record makes room for its next.
    for _ in 0..3 {
        let id = ulid();
        records
            .begin(&key(ORG, &id), [0; 32], None, NOW + 3600, NOW)
            .unwrap();
        records.finish(&key(ORG, &id), &[]);
    }
    assert_eq!(records.of_org(OrgId::from_str(ORG).unwrap()), 1);
    let theirs = key(OTHER_ORG, &ulid());
    records
        .begin(&theirs, [0; 32], None, NOW + 3600, NOW)
        .unwrap();
    assert_eq!(records.len(), 2);
    // A large inline body is kept only up to the fill cap.
    records.record(&theirs, &big_step("a"));
    assert!(records.bytes() < 128 * 1024, "{}", records.bytes());
    records.finish(&theirs, &[]);
    let resumed = records
        .begin(&theirs, [0; 32], None, NOW + 3600, NOW)
        .unwrap();
    assert!(resumed["a"].result.as_ref().unwrap().body.is_none());
    records.finish(&theirs, &[]);
    // Kept at most `retain_secs`, whatever `exp` the steps carry.
    records
        .begin(&key(ORG, &ulid()), [0; 32], None, NOW + 3600, NOW + 61)
        .unwrap();
    assert_eq!(records.len(), 1, "both older records expired");
}

#[test]
fn the_byte_caps_hold_while_a_record_grows() {
    let records = BatchRecords::new(RecordLimits {
        max_batches: 100,
        max_bytes: 40 * 1024,
        retain_secs: 600,
    });
    let key = key(ORG, &ulid());
    records.begin(&key, [0; 32], None, NOW + 60, NOW).unwrap();
    // Twenty steps of 3 KiB bodies against an org share of 4 KiB.
    for n in 0..20 {
        records.record(&key, &sized_step(&format!("s{n}"), 3 * 1024));
    }
    let kept = records.bytes();
    assert!(kept < 4 * 1024 + 20 * 1024, "{kept} bytes kept");
    records.finish(&key, &[]);
    let resumed = records.begin(&key, [0; 32], None, NOW + 60, NOW).unwrap();
    assert_eq!(
        resumed.len(),
        20,
        "every step is still recorded as finished"
    );
    let without_body = resumed
        .values()
        .filter(|step| step.result.as_ref().unwrap().body.is_none())
        .count();
    assert!(without_body >= 18, "{without_body} steps lost their body");
}

#[tokio::test]
async fn a_step_refused_before_it_was_sent_is_retried_on_resend() {
    let (exec, server) = world(Duration::ZERO).await;
    let mut needs_a = step("b", &["a"], call("/v1/b/x"));
    needs_a["fills"] = json!([{ "at": "/request/url/path/2", "from": "a", "pointer": "/absent" }]);
    let first = batch(vec![step("a", &[], call("/v1/a")), needs_a]);
    let result = run(&exec, &first).await;
    let b = named(&result, "b");
    assert_eq!(
        b.result.as_ref().unwrap().cause.as_deref(),
        Some("fill pointer")
    );
    assert_eq!(b.meta.reason.as_deref(), Some("not_sent"));
    assert!(result.resume.is_some(), "b did not finish");
    let again = run(&exec, &first).await;
    assert_eq!(named(&again, "a").meta.reason.as_deref(), Some("recorded"));
    assert_eq!(named(&again, "b").meta.reason.as_deref(), Some("not_sent"));
    assert_eq!(server.requests(), 1);
}

#[tokio::test]
async fn a_call_refused_by_an_open_breaker_can_be_sent_again_under_its_id() {
    let (broker, server) = network(Duration::ZERO).await;
    server.status.store(503, Ordering::SeqCst);
    let clock = Arc::new(ManualClock::default());
    let mut config = PoolsConfig::new(Site::Sidecar);
    config.clock = clock.clone();
    let exec = executor(broker, "replica-a").with_pools(config);
    for _ in 0..5 {
        exec.run_json(&bytes(&call("/v1/x"))).await;
    }
    let held = call("/v1/x");
    let refused = exec.run_json(&bytes(&held)).await;
    assert!(refused.meta.breaker, "{refused:?}");
    server.status.store(200, Ordering::SeqCst);
    clock.advance(Duration::from_secs(40));
    let sent = exec.run_json(&bytes(&held)).await;
    assert_eq!(
        sent.status,
        Status::Ok,
        "nothing was sent the first time: {sent:?}"
    );
    assert_eq!(server.requests(), 6);
}
