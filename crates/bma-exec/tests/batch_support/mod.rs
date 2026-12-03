//! A batch world for the `exec.batch` tests: an executor on the scripted network in front of a
//! keep-alive server, and `ExecBatch` JSON. Made-up values and `example.com` hosts only.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use bma_broker::Broker;
use bma_exec::batch::run_json;
use bma_exec::{BatchResult, Executor, Outcome, Status, StepResult};
use serde_json::{Value, json};

use crate::exec_support::{ORG, PROJECT, bytes, executor, http_request, ulid};
use crate::pool_support::{KeepAlive, keep_alive};
use crate::support::{BOUND_IP, Net, Pki, broker};

pub const HOST: &str = "api.example.com";

/// The broker of a world: kept so a test can build a second executor on it.
pub async fn network(delay: Duration) -> (Broker, KeepAlive) {
    let pki = Pki::new();
    let server = keep_alive(pki.server(&[HOST], &[b"http/1.1"]), delay).await;
    let net = Arc::new(Net::default());
    net.answer(HOST, &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    (broker(&net, &pki), server)
}

pub async fn world(delay: Duration) -> (Executor, KeepAlive) {
    let (broker, server) = network(delay).await;
    (executor(broker, "replica-a"), server)
}

pub fn call(path: &str) -> Value {
    http_request(&format!("https://{HOST}{path}"), &[HOST])
}

pub fn step(id: &str, after: &[&str], exec: Value) -> Value {
    json!({ "id": id, "after": after, "exec": exec })
}

pub fn batch(steps: Vec<Value>) -> Value {
    json!({ "v": 1, "id": ulid(), "org": ORG, "project": PROJECT, "steps": steps })
}

/// `batch` moved to `org`: the batch and every step's call.
pub fn in_org(mut batch: Value, org: &str) -> Value {
    batch["org"] = json!(org);
    for step in batch["steps"].as_array_mut().unwrap() {
        step["exec"]["org"] = json!(org);
        step["exec"]["id"] = json!(ulid());
    }
    batch
}

pub async fn run(exec: &Executor, batch: &Value) -> BatchResult {
    run_json(exec, &bytes(batch)).await
}

pub fn named<'a>(result: &'a BatchResult, id: &str) -> &'a StepResult {
    result.steps.iter().find(|step| step.id == id).unwrap()
}

pub fn ok(step: &StepResult) -> bool {
    step.outcome == Outcome::Done && step.result.as_ref().unwrap().status == Status::Ok
}
