//! The executor of a test call (`Executor::with_keyring`, the sidecar's `POST /v1/vault/test`)
//! opens with another keyring, and its calls are the main executor's work: an id runs once
//! across both, the host's admission is asked, and a cancel or a drain stops them.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod admission_support;
mod batch_support;
mod exec_support;
mod pool_support;

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use admission_support::{Ledger, run};
use batch_support::network;
use bma_broker::pool::DrainScope;
use bma_exec::work::Cancel;
use bma_types::{Code, OrgId};
use bma_vault::Injection;
use exec_support::{
    ORG, TestKeyring, bytes, executor, http_request, item_id, sealed_value, with_secret,
};
use serde_json::{Value, json};
use support::{Net, Pki, broker};

const GRANT: &str = "0192f0c0-6666-7000-8000-00000000000c";

fn secret_call() -> Value {
    let item = item_id(1);
    let value = b"canary-test-call-0001";
    let sealed = sealed_value(item, value, &["api.example.com"], Injection::Bearer);
    let url = "https://api.example.com/v1/me";
    let mut call = with_secret(http_request(url, &[]), item, vec![sealed]);
    call["actor"]["grant"] = json!(GRANT);
    call
}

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
async fn an_id_runs_once_whichever_executor_it_meets_first() {
    let (broker, server) = network(Duration::ZERO).await;
    let exec = executor(broker, "replica-a");
    for test_first in [true, false] {
        let message = bytes(&secret_call());
        let tested = exec.with_keyring(Arc::new(TestKeyring));
        let (first, second) = if test_first {
            (&tested, &exec)
        } else {
            (&exec, &tested)
        };
        assert_eq!(first.run_json(&message).await.code, None);
        let again = second.run_json(&message).await;
        assert_eq!(
            again.code,
            Some(Code::BrokerRequestReplayed),
            "{test_first}"
        );
        // And in a test after that test, which has an executor of its own.
        let third = exec.with_keyring(Arc::new(TestKeyring));
        let again = third.run_json(&message).await;
        assert_eq!(
            again.code,
            Some(Code::BrokerRequestReplayed),
            "{test_first}"
        );
    }
    assert_eq!(server.requests(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_and_a_drain_of_the_executor_stop_a_test_call() {
    let org = OrgId::from_str(ORG).unwrap();
    for drained in [false, true] {
        let (broker, server) = network(Duration::from_secs(60)).await;
        let exec = executor(broker, "replica-a");
        let tested = exec.with_keyring(Arc::new(TestKeyring));
        let running = tokio::spawn(async move { tested.run_json(&bytes(&secret_call())).await });
        until(|| server.requests() == 1).await;
        let stopped = if drained {
            let scope = DrainScope {
                org: Some(org),
                connection: None,
                items: vec![item_id(1)],
            };
            exec.drain(&scope).await.stopped
        } else {
            let cancel = Cancel {
                org,
                actor: None,
                grant: Some(GRANT.into()),
                membership: None,
            };
            exec.cancel(&cancel).unwrap()
        };
        assert_eq!(stopped, 1, "drained: {drained}");
        let code = running.await.unwrap().code;
        let expected = if drained {
            Code::BrokerDraining
        } else {
            Code::SecretNotGranted
        };
        assert_eq!(code, Some(expected));
    }
}

/// It asks the host's admission too: an id the host admitted once runs nowhere again.
#[tokio::test]
async fn an_executor_with_another_keyring_asks_the_same_admission() {
    let (net, pki) = (Arc::new(Net::default()), Pki::new());
    let ledger = Arc::new(Ledger::default());
    let exec = executor(broker(&net, &pki), "replica-a").with_admission(ledger.clone());
    let message = bytes(&http_request(
        "https://api.example.com/v1",
        &["api.example.com"],
    ));
    let id = serde_json::from_slice::<serde_json::Value>(&message).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    ledger.held.lock().unwrap().insert(id);
    let other = exec.with_keyring(Arc::new(TestKeyring));
    assert_eq!(
        run(&other, &message).await.code,
        Some(Code::BrokerRequestReplayed)
    );
    assert!(net.dialed.lock().unwrap().is_empty());
}

/// The canonical request of a test call names its secret as any other call's does.
#[tokio::test]
async fn a_test_call_is_the_request_an_ordinary_call_is() {
    let (broker, _server) = network(Duration::ZERO).await;
    let exec = executor(broker, "replica-a");
    let tested = exec.with_keyring(Arc::new(TestKeyring));
    let hash = async |executor: &bma_exec::Executor, call: Value| {
        let result = executor.run_json(&bytes(&call)).await;
        assert_eq!(result.code, None, "{result:?}");
        result.request_hash.unwrap()
    };
    let ordinary = hash(&exec, secret_call()).await;
    assert_eq!(hash(&tested, secret_call()).await, ordinary);
    let item = item_id(2);
    let value = b"canary-test-call-0002";
    let sealed = sealed_value(item, value, &["api.example.com"], Injection::Bearer);
    let mut other = with_secret(secret_call(), item, vec![sealed]);
    assert_ne!(hash(&tested, other.clone()).await, ordinary);
    other["id"] = json!(exec_support::ulid());
    other["connection"]["secret"] = Value::Null;
    other["connection"]["hosts"] = json!(["api.example.com"]);
    other["items"] = json!([]);
    assert_ne!(hash(&tested, other).await, ordinary);
}
