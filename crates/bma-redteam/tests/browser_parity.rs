//! The browser core and the native executor give one answer to one request (104/23). The table is
//! `crates/bma-core-wasm/tests/parity/cases.json`; this is its native half: `bma_exec::Executor`
//! with the extension's capability set, the helper's own gate (`LocalGate`) and its admission
//! (`ExecIds`, the ceiling on `exp`). The other half runs in Chrome
//! (`crates/bma-core-wasm/tests/web_parity.rs`), so a check only one of them has turns one red.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;
#[path = "../../bma-core-wasm/tests/parity/mod.rs"]
mod parity;
#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

use std::sync::Arc;

use bma_broker::{Broker, Profile};
use bma_daemon::admit::ExecIds;
use bma_daemon::gate::{LedgerApprovals, LocalGate};
use bma_daemon::trust::Trust;
use bma_exec::{Executor, MemoryHandles, Parts};
use exec_support::{
    FixedClock, NOW, ORG, TestKeyring, bytes, http_request, item_id, sealed_value, with_secret,
};
use support::{Recorded, broker, reply, single};

/// Echoes the request's `authorization`, after the bytes and under the encoding of `answer`.
fn echo(answer: Option<(&'static str, &'static [u8])>) -> support::Handler {
    Arc::new(move |request: &Recorded| {
        let auth = request.header("authorization").unwrap_or("none");
        let mut headers = vec![("content-type", "application/json")];
        headers.extend(answer.map(|(encoding, _)| ("content-encoding", encoding)));
        let start = answer.map_or(&b""[..], |(_, start)| start);
        let echo = format!("{{\"echo\":\"{auth}\"}}");
        reply(200, &headers, &[start, echo.as_bytes()].concat())
    })
}

/// An executor as a helper builds one, with the extension's capability set.
fn executor(broker: Broker, dir: &std::path::Path) -> Executor {
    let key = bma_approval::sealed::MacKey::new([5; 32]);
    let trust = Arc::new(Trust::open(dir, key).unwrap());
    let gates = parity::gates();
    trust
        .dir()
        .save_gates(trust.key(), trust.ledger(), &gates)
        .unwrap();
    let org = ORG.parse().unwrap();
    let clock = Arc::new(FixedClock(NOW));
    Executor::new(Parts {
        broker: Broker {
            profile: Profile::Extension,
            ..broker
        },
        keyring: Arc::new(TestKeyring),
        op: None,
        bw: None,
        clock: clock.clone(),
        handles: Arc::new(MemoryHandles::new()),
        gate: Arc::new(LocalGate::new(trust.clone(), org, clock.clone())),
        approvals: Arc::new(LedgerApprovals::new(trust.clone(), org)),
        replica: "ext".into(),
    })
    .with_admission(Arc::new(ExecIds::new(trust, clock)))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_native_executor_answers_the_shared_table() {
    for case in parity::cases() {
        let (net, pki, server) = single(echo(case.answer())).await;
        let dir = tempfile::tempdir().unwrap();
        let exec = executor(broker(&net, &pki), dir.path());
        let (inject, value) = case.sealed();
        let item = sealed_value(item_id(1), &value, &["api.example.com"], inject);
        let url = "https://api.example.com/v1/items";
        let base = http_request(url, &["api.example.com"]);
        let mut request = with_secret(base, item_id(1), vec![item]);
        case.edit(&mut request);
        let result = exec.run_json(&bytes(&request)).await;
        let result = serde_json::to_value(&result).unwrap();
        case.judge(&result, server.requests().len());
    }
}
