//! The daemon binds no TCP or UDP listener: read from the operating system (`/proc/<pid>/fd` and
//! `/proc/<pid>/net/*`), not from what the daemon believes, after start and after 20 mixed
//! requests. Linux only: other systems are checked by the owner by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::collections::HashSet;
use std::sync::Arc;

use serde_json::json;
use support::exec::{CONNECTION, http_exec};
use support::node::envelope;
use support::pki::{Handler, serve};
use support::seed::{enrol, mark_local};
use support::{ORG_A, World};

/// The socket inodes `pid` holds open.
fn sockets(pid: u32) -> HashSet<String> {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter_map(|target| {
            let text = target.to_string_lossy().into_owned();
            text.strip_prefix("socket:[")?
                .strip_suffix(']')
                .map(str::to_owned)
        })
        .collect()
}

/// Rows of `/proc/<pid>/net/<table>` for the inodes in `mine` that listen: TCP in state `0A`,
/// UDP with no remote address.
fn listening(pid: u32, table: &str, mine: &HashSet<String>) -> Vec<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/net/{table}")).unwrap_or_default();
    text.lines()
        .skip(1)
        .filter(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (remote, state, inode) = (fields[2], fields[3], fields[9]);
            let open = if table.starts_with("tcp") {
                state == "0A"
            } else {
                remote.ends_with(":0000")
                    && remote.trim_end_matches(":0000").chars().all(|c| c == '0')
            };
            mine.contains(inode) && open
        })
        .map(str::to_owned)
        .collect()
}

fn assert_no_listener(pid: u32) {
    let mine = sockets(pid);
    assert!(
        !mine.is_empty(),
        "the daemon holds no socket at all: the check sees nothing"
    );
    for table in ["tcp", "tcp6", "udp", "udp6"] {
        let rows = listening(pid, table, &mine);
        assert!(rows.is_empty(), "{table}: {rows:?}");
    }
}

#[test]
fn the_check_finds_a_planted_listener() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let pid = std::process::id();
    let mine = sockets(pid);
    assert!(!listening(pid, "tcp", &mine).is_empty());
    assert!(!listening(pid, "udp", &mine).is_empty());
    drop((listener, udp));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_tcp_or_udp_listener_after_start_and_twenty_requests() {
    let world = World::new().await;
    let seeded = enrol(&world, "acme", ORG_A, Vec::new());
    mark_local(&world, &seeded, CONNECTION);
    let handler: Handler = Arc::new(|_| (200, Vec::new(), b"{}".to_vec()));
    let api = serve(world.pki.server("127.0.0.1"), handler).await;
    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;
    let _ = helper.ask("status").await;
    assert_no_listener(helper.pid());

    let url = format!("https://127.0.0.1:{}/v1/x", api.port());
    let mixed = |n: usize| match n % 7 {
        0 => envelope("ping", json!({})),
        1 => envelope(
            "exec",
            http_exec(
                ORG_A,
                &seeded.vault,
                api.port(),
                b"not-a-real-key-000001",
                "GET",
                &url,
                None,
            ),
        ),
        2 => envelope(
            "chunk",
            json!({ "xfer": format!("x{n}"), "seq": 0, "last": true, "data_b64": "e30=" }),
        ),
        3 => envelope("secret.evict", json!({ "item_ids": [] })),
        4 => envelope("handle.read", json!({})),
        5 => envelope("frobnicate", json!({})),
        _ => envelope("gate.change", json!({ "gates": "not a set" })),
    };
    for n in 0..20 {
        let reply = device.request(mixed(n)).await;
        assert!(reply["t"].as_str().unwrap().ends_with(".result"), "{reply}");
    }
    let _ = helper.ask("doctor").await;
    assert_no_listener(helper.pid());
    assert!(helper.stop().await.success());
}
