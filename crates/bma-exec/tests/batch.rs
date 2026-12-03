//! `exec.batch` (slice 19): fills refused at parse, `resolved` steps that send nothing, at most
//! five requests in flight per connection, taint carried by fills, failures, the deadline and
//! `resume` without a second execution.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;
mod pool_support;

use std::sync::Arc;
use std::time::Duration;

use bma_exec::batch::run_json;
use bma_exec::{BatchResult, ExecFlag, Executor, Outcome, Status, StepResult};
use bma_types::Code;
use exec_support::{ORG, PROJECT, bytes, executor, http_request, ulid};
use pool_support::{KeepAlive, keep_alive};
use serde_json::{Value, json};
use support::{BOUND_IP, Net, Pki, broker};

const HOST: &str = "api.example.com";

async fn world(delay: Duration) -> (Executor, KeepAlive) {
    let pki = Pki::new();
    let server = keep_alive(pki.server(&[HOST], &[b"http/1.1"]), delay).await;
    let net = Arc::new(Net::default());
    net.answer(HOST, &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    (executor(broker(&net, &pki), "replica-a"), server)
}

fn call(path: &str) -> Value {
    http_request(&format!("https://{HOST}{path}"), &[HOST])
}

fn step(id: &str, after: &[&str], exec: Value) -> Value {
    json!({ "id": id, "after": after, "exec": exec })
}

fn batch(steps: Vec<Value>) -> Value {
    json!({ "v": 1, "id": ulid(), "org": ORG, "project": PROJECT, "steps": steps })
}

async fn run(exec: &Executor, batch: &Value) -> BatchResult {
    run_json(exec, &bytes(batch)).await
}

fn named<'a>(result: &'a BatchResult, id: &str) -> &'a StepResult {
    result.steps.iter().find(|step| step.id == id).unwrap()
}

fn ok(step: &StepResult) -> bool {
    step.outcome == Outcome::Done && step.result.as_ref().unwrap().status == Status::Ok
}

#[tokio::test]
async fn a_fill_that_reaches_the_host_the_connection_or_consent_is_refused_at_parse() {
    let (exec, server) = world(Duration::ZERO).await;
    for at in [
        "/request/url/host",
        "/request/url",
        "/request/url/scheme",
        "/request/url/port",
        "/request/method",
        "/request/headers/0/0",
        "/request/headers/1/1",
        "/connection/id",
        "/connection/hosts/0",
        "/consent/confirmed_by_user",
        "/approval",
        "/items/0",
        "/nonce",
        "/exp",
    ] {
        let mut later = call("/v1/next");
        later["request"]["headers"] = json!([["x-page", "1"], ["authorization", "x"]]);
        let mut second = step("b", &["a"], later);
        second["fills"] = json!([{ "at": at, "from": "a", "pointer": "/id" }]);
        let result = run(&exec, &batch(vec![step("a", &[], call("/v1/me")), second])).await;
        assert_eq!(result.status, Status::Refused, "{at}");
        assert_eq!(result.code, Some(Code::BrokerRequestInvalid), "{at}");
        assert!(result.steps.is_empty(), "{at}");
    }
    // A fill from a step it does not wait for, and a cycle.
    let mut loose = step("b", &[], call("/v1/x"));
    loose["fills"] = json!([{ "at": "/request/url/path/1", "from": "a", "pointer": "/id" }]);
    let result = run(&exec, &batch(vec![step("a", &[], call("/v1/me")), loose])).await;
    assert_eq!(result.cause.as_deref(), Some("fill from"));
    let cycle = batch(vec![
        step("a", &["b"], call("/1")),
        step("b", &["a"], call("/2")),
    ]);
    assert_eq!(
        run(&exec, &cycle).await.cause.as_deref(),
        Some("after cycle")
    );
    assert_eq!(server.requests(), 0, "nothing was sent");
}

#[tokio::test]
async fn a_resolved_step_answers_needs_decision_and_sends_nothing() {
    let (exec, server) = world(Duration::ZERO).await;
    let single = call("/v1/me");
    let mut resolved = step("a", &[], single.clone());
    resolved["policy"] = json!("resolved");
    let result = run(&exec, &batch(vec![resolved])).await;
    let step = named(&result, "a");
    assert_eq!(step.outcome, Outcome::NeedsDecision, "{result:?}");
    assert!(step.result.is_none());
    let decision = step.decision.as_ref().unwrap();
    assert_eq!(decision.method.as_deref(), Some("GET"));
    assert_eq!(decision.host, HOST);
    assert_eq!(decision.path.as_deref(), Some("/v1/me"));
    assert_eq!(server.requests(), 0);
    // The app decides, then sends the step alone under the same id: same hash.
    let alone = exec.run_json(&bytes(&single)).await;
    assert_eq!(alone.status, Status::Ok, "{alone:?}");
    assert_eq!(
        alone.request_hash.as_deref(),
        Some(decision.request_hash.as_str())
    );
    assert!(
        result.resume.is_some(),
        "a step that needs a decision did not finish"
    );
}

#[tokio::test]
async fn six_parallel_steps_on_one_connection_run_at_most_five_at_once() {
    let (exec, server) = world(Duration::from_millis(1500)).await;
    let steps = (0..6)
        .map(|n| step(&format!("s{n}"), &[], call(&format!("/v1/{n}"))))
        .collect();
    let result = run(&exec, &batch(steps)).await;
    assert!(result.steps.iter().all(ok), "{result:?}");
    assert_eq!(server.most_in_flight(), 5);
    let mut arrivals = server.arrivals();
    arrivals.sort();
    let last = arrivals[5].duration_since(arrivals[0]);
    assert!(
        last >= Duration::from_millis(1000),
        "the sixth waited: {last:?}"
    );
    assert!(result.resume.is_none());
}

#[tokio::test]
async fn a_filled_step_carries_tainted_input_and_its_dependents_session_tainted() {
    let (exec, server) = world(Duration::ZERO).await;
    let mut filled = step("b", &["a"], call("/v1/users/placeholder"));
    filled["fills"] = json!([{ "at": "/request/url/path/2", "from": "a", "pointer": "/id" }]);
    let steps = vec![
        step("a", &[], call("/v1/me")),
        filled,
        step("c", &["b"], call("/v1/after")),
    ];
    let result = run(&exec, &batch(steps)).await;
    assert!(result.steps.iter().all(ok), "{result:?}");
    assert!(server.paths().contains(&"/v1/users/42".to_owned()));
    let (a, b, c) = (
        named(&result, "a"),
        named(&result, "b"),
        named(&result, "c"),
    );
    assert!(!a.session_tainted);
    assert!(
        !a.result
            .as_ref()
            .unwrap()
            .flags
            .contains(&ExecFlag::TaintedInput)
    );
    assert!(b.session_tainted);
    assert!(
        b.result
            .as_ref()
            .unwrap()
            .flags
            .contains(&ExecFlag::TaintedInput)
    );
    assert!(c.session_tainted, "a dependent of a filled step");
    assert!(
        !c.result
            .as_ref()
            .unwrap()
            .flags
            .contains(&ExecFlag::TaintedInput)
    );
    let wire = serde_json::to_value(b).unwrap();
    assert!(
        wire["result"]["flags"]
            .as_array()
            .unwrap()
            .contains(&json!("tainted_input"))
    );
}

#[tokio::test]
async fn dependents_of_a_failed_step_are_skipped_and_independents_finish() {
    let (exec, _server) = world(Duration::from_millis(300)).await;
    let unbound = http_request("https://other.example.com/x", &[HOST]);
    let steps = vec![
        step("bad", &[], unbound),
        step("after_bad", &["bad"], call("/v1/a")),
        step("slow", &[], call("/v1/slow")),
        step("after_slow", &["slow"], call("/v1/b")),
    ];
    let result = run(&exec, &batch(steps.clone())).await;
    let bad = named(&result, "bad");
    assert_eq!(bad.result.as_ref().unwrap().code, Some(Code::HostNotBound));
    let skipped = named(&result, "after_bad");
    assert_eq!(skipped.outcome, Outcome::Skipped);
    assert_eq!(skipped.meta.reason.as_deref(), Some("dependency"));
    assert!(ok(named(&result, "slow")) && ok(named(&result, "after_slow")));
    // With stop_on_error the failure stops what has not started yet.
    let fresh: Vec<Value> = steps
        .into_iter()
        .map(|mut step| {
            step["exec"]["id"] = json!(ulid());
            step
        })
        .collect();
    let mut stopping = batch(fresh);
    stopping["stop_on_error"] = json!(true);
    let result = run(&exec, &stopping).await;
    assert!(ok(named(&result, "slow")), "started before the failure");
    let stopped = named(&result, "after_slow");
    assert_eq!(stopped.meta.reason.as_deref(), Some("stop_on_error"));
}

#[tokio::test]
async fn past_the_deadline_steps_skip_and_a_resend_never_runs_a_finished_step_twice() {
    let (exec, server) = world(Duration::from_millis(600)).await;
    let mut first = batch(vec![
        step("a", &[], call("/v1/a")),
        step("b", &["a"], call("/v1/b")),
    ]);
    first["deadline_ms"] = json!(200);
    let result = run(&exec, &first).await;
    assert!(ok(named(&result, "a")), "a started in time and finished");
    let b = named(&result, "b");
    assert_eq!(b.outcome, Outcome::Skipped);
    assert_eq!(b.meta.reason.as_deref(), Some("deadline"));
    let token = result.resume.clone().unwrap();
    assert_eq!(server.requests(), 1);
    let mut again = first.clone();
    again["resume"] = json!(token);
    again["deadline_ms"] = json!(5000);
    let resumed = run(&exec, &again).await;
    let a = named(&resumed, "a");
    assert_eq!(a.meta.reason.as_deref(), Some("recorded"));
    assert_eq!(a.result, named(&result, "a").result, "the recorded answer");
    assert!(ok(named(&resumed, "b")));
    assert!(resumed.resume.is_none());
    assert_eq!(server.requests(), 2, "a ran once, b once");
    // The same id again, token or not, runs nothing that finished.
    let replay = run(&exec, &first).await;
    assert!(
        replay
            .steps
            .iter()
            .all(|step| step.meta.reason.as_deref() == Some("recorded"))
    );
    assert_eq!(server.requests(), 2);
    // A token of another batch is refused.
    let mut foreign = batch(vec![step("a", &[], call("/v1/a"))]);
    foreign["resume"] = json!(token);
    assert_eq!(run(&exec, &foreign).await.cause.as_deref(), Some("resume"));
}
