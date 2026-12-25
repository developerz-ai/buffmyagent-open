//! A vendor tool that fails and prints everything it was given, on stdout and on stderr: the token
//! it signs in with and a value it had already read. Neither is in the result of the call or in any
//! log line at `TRACE`. Unix only: the fakes are `/bin/sh` scripts.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod exec_support;
#[path = "../../bma-resolve/tests/fake_cli/mod.rs"]
mod fake_cli;
#[path = "../../bma-broker/tests/log_support/mod.rs"]
mod log_support;
#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

use std::sync::Arc;

use bma_exec::{AllowAll, Executor, MemoryApprovals, MemoryHandles, Parts};
use bma_resolve::{BwRegion, BwSource, Source, bw, locate};
use bma_types::Code;
use bma_vault::{Content, ExternalRef, ExternalSource, Injection};
use exec_support::{
    FixedClock, NOW, TestKeyring, bytes, http_request, item_id, sealed_content, sealed_value,
};
use fake_cli::{Dir, fake_op, op_token};
use log_support::{held_in, record};
use serde_json::{Value, json};
use support::{broker, reply, single};

const BW_TOKEN: &str = "0.canary-vendor-access-token-0001";
const READ: &str = "canary-value-the-tool-had-read-0002";
const BW_PROJECT: &str = "0192f0c0-aaaa-7000-8000-000000000001";

/// Prints its arguments, its token and a value, both ways, then ends as `end` says. Of its
/// environment the token alone: the rest is paths, which are new in every run.
fn telling(end: &str) -> String {
    format!(
        "touch \"$D/ran\"\nfor out in 1 2; do\n  {{ echo \"$@\"; echo \"$OP_SERVICE_ACCOUNT_TOKEN$BWS_ACCESS_TOKEN\"; echo '{READ}'; }} >&$out\ndone\n{end}"
    )
}

/// A call whose bearer is the value at `path` in the vault of `source`, read with `token`.
fn request(source: ExternalSource, path: &str, token: &str, hosts: &[&str]) -> Value {
    let (adapter, item) = (item_id(0x20), item_id(0x21));
    let scheme = match source {
        ExternalSource::Op => "op",
        ExternalSource::Bw => "bw",
    };
    let external = Content::External(ExternalRef {
        source,
        path: path.into(),
        adapter_item: adapter,
    });
    let mut request = http_request("https://api.example.com/v1/me", &[]);
    request["connection"]["secret"] = json!({
        "reference": format!("{scheme}://{path}"), "item": item.to_string(),
        "fallback": [], "revoked": false, "expires_at": null
    });
    request["items"] = json!([
        sealed_value(adapter, token.as_bytes(), hosts, Injection::Bearer),
        sealed_content(item, 1, external, &["api.example.com"], Injection::Bearer),
    ]);
    request
}

type AnySource = Option<Arc<dyn Source + Send + Sync>>;

#[tokio::test]
async fn a_vendor_tool_that_tells_all_and_fails_leaves_nothing() {
    let log = record();
    let ok = Arc::new(|_: &support::Recorded| reply(200, &[], b"ok")) as support::Handler;
    let (net, pki, server) = single(ok).await;
    let op_token = op_token();
    let op_path = "agents/example/credential";
    let bw_path = format!("{BW_PROJECT}/db-password/value");
    let hidden: [&[u8]; 3] = [op_token.as_bytes(), BW_TOKEN.as_bytes(), READ.as_bytes()];
    // An error exit, a crash, and more output than is ever read.
    for end in [
        "exit 1",
        "kill -9 $$",
        "/bin/dd if=/dev/zero bs=1024 count=9000 2>/dev/null",
    ] {
        let dir = Dir::new("tells-op");
        let op: AnySource = Some(Arc::new(fake_op(&dir, &telling(end))));
        let bw_dir = Dir::new("tells-bw");
        let version = "case \"$1\" in --version) echo 'bws 1.0.0'; exit 0;; esac";
        let script = bw_dir.script("bws", &format!("{version}\n{}", telling(end)));
        let cli = locate(&[script], bw::MAJOR, &bw_dir.scratch()).unwrap();
        let bw = BwSource::new(cli, BwRegion::Us, FixedClock(NOW)).unwrap();
        let bw: AnySource = Some(Arc::new(bw));
        let bw_hosts = ["api.bitwarden.com", "identity.bitwarden.com"];
        let calls = [
            (
                request(
                    ExternalSource::Op,
                    op_path,
                    &op_token,
                    &["my.1password.com"],
                ),
                (op, None),
                &dir,
            ),
            (
                request(ExternalSource::Bw, &bw_path, BW_TOKEN, &bw_hosts),
                (None, bw),
                &bw_dir,
            ),
        ];
        for (request, (op, bw), dir) in calls {
            let executor = Executor::new(Parts {
                broker: broker(&net, &pki),
                keyring: Arc::new(TestKeyring),
                op,
                bw,
                clock: Arc::new(FixedClock(NOW)),
                handles: Arc::new(MemoryHandles::new()),
                gate: Arc::new(AllowAll),
                approvals: Arc::new(MemoryApprovals::default()),
                replica: "replica-a".into(),
            });
            let result = executor.run_json(&bytes(&request)).await;
            assert!(dir.file("ran").exists(), "the tool never ran: {result:?}");
            assert_eq!(
                result.code,
                Some(Code::SecretSourceUnavailable),
                "{end}: {result:?}"
            );
            let said = serde_json::to_vec(&result).unwrap();
            assert!(held_in(&said, &hidden).is_empty(), "{end}: {result:?}");
        }
    }
    assert!(
        server.requests().is_empty(),
        "a call left with no credential"
    );
    tracing::info!("every call has failed");
    log.assert_free_of(&hidden);
}
