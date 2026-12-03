//! A canary secret and the canary `bmh_` token, used in calls: absent from every file under the
//! config, state and scratch directories (logs at `debug` included), and from the environment and
//! arguments of the daemon and every process it started.
//!
//! The run token of `107/14` (`run.start`) has no message to carry it yet; its custody is proven in
//! process by `crates/bma-daemon/tests/sealed_open.rs` and `bma-shim`'s run mode tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::path::Path;
use std::sync::Arc;

use serde_json::json;
use support::exec::{CONNECTION, http_exec};
use support::node::envelope;
use support::pki::{Handler, serve};
use support::seed::{enrol, mark_local};
use support::{ORG_A, World};

fn files(dir: &Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).unwrap();
        if meta.is_dir() {
            files(&path, found);
        } else if meta.is_file() {
            found.push(path);
        }
    }
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// The daemon and every process whose parent chain reaches it.
fn tree(root: u32) -> Vec<u32> {
    let mut all = vec![root];
    let mut at = 0;
    while at < all.len() {
        let parent = all[at];
        for entry in std::fs::read_dir("/proc").unwrap().flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            let ppid = status
                .lines()
                .find_map(|l| l.strip_prefix("PPid:"))
                .map(str::trim);
            if ppid == Some(parent.to_string().as_str()) && !all.contains(&pid) {
                all.push(pid);
            }
        }
        at += 1;
    }
    all
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_secret_or_token_reaches_a_file_an_environment_or_an_argument() {
    let world = World::new().await;
    let seeded = enrol(&world, "acme", ORG_A, Vec::new());
    mark_local(&world, &seeded, CONNECTION);
    let secret = format!("{}-{}-{}", "canary", "secret", std::process::id());
    let echo = secret.clone();
    let handler: Handler = Arc::new(move |_| {
        (
            200,
            Vec::new(),
            format!("{{\"leak\":\"{echo}\"}}").into_bytes(),
        )
    });
    let api = serve(world.pki.server("127.0.0.1"), handler).await;
    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;
    let url = format!("https://127.0.0.1:{}/v1/x", api.port());
    for _ in 0..3 {
        let call = http_exec(
            ORG_A,
            &seeded.vault,
            api.port(),
            secret.as_bytes(),
            "GET",
            &url,
            None,
        );
        let reply = device.request(envelope("exec", call)).await;
        assert_eq!(reply["body"]["status"], "ok", "{reply}");
    }
    let _ = device
        .request(envelope(
            "secret.evict",
            json!({ "item_ids": [support::exec::ITEM] }),
        ))
        .await;
    let _ = helper.ask("doctor").await;
    let token = device.bearer.clone();
    assert!(token.starts_with(&support::cloud::canary_prefix()));
    let needles = [secret.as_bytes(), token.as_bytes()];

    let pid = helper.pid();
    for process in tree(pid) {
        for part in ["environ", "cmdline"] {
            let bytes = std::fs::read(format!("/proc/{process}/{part}")).unwrap_or_default();
            for needle in needles {
                assert!(!holds(&bytes, needle), "process {process} {part}");
            }
        }
    }
    assert!(helper.stop().await.success());
    let mut found = Vec::new();
    files(&world.dir, &mut found);
    assert!(
        found
            .iter()
            .any(|f| f.extension().is_some_and(|e| e == "log")),
        "the log is scanned too"
    );
    assert!(found.iter().any(|f| f.ends_with("consumed.redb")));
    for file in found {
        let bytes = std::fs::read(&file).unwrap();
        for needle in needles {
            assert!(!holds(&bytes, needle), "{}", file.display());
        }
    }
}
