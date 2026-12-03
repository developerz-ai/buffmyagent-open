//! `105/18`: a helper told to use a proxy that is down, with no fallback listed, fails closed and
//! the target sees no direct connection. Proxy and egress requests are `104/20`'s and not built:
//! `bma-exec` refuses a request carrying `proxy` or `egress` with `X_HELPER_UNSUPPORTED` before
//! anything is resolved, so this asserts fail-closed against that refusal. When `104/20` lands
//! the expected code becomes `X_HOST_PROXY_UNREACHABLE`; the target's count must stay zero.

// The daemon's Unix socket, `/proc` and the fake cloud's device socket: Linux only.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use bma_approval::Tier;
use p256::ecdsa::SigningKey;
use serde_json::json;
use support::attack::{OWNER, bound_item, call, exec, secret_row, with};
use support::exec::CONNECTION;
use support::seed::{enrol, mark_local, pin};
use support::watch::{Counter, dead_port, sockets_to};
use support::{ORG_A, World};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn helper_fallback_leak_dead_proxy_never_goes_direct() {
    let world = World::new().await;
    let passkey = SigningKey::from_slice(&[24; 32]).unwrap();
    let seeded = enrol(
        &world,
        "acme",
        ORG_A,
        vec![pin(&passkey, "passkey-1", Tier::High)],
    );
    // The owner's own, bound, marked connection: a direct call would reach the target.
    mark_local(&world, &seeded, CONNECTION);
    let target = Counter::start().await;
    let proxy = dead_port();
    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;

    let port = target.port();
    let url = format!("https://127.0.0.1:{port}/");
    let base = || {
        call(
            ORG_A,
            OWNER,
            secret_row("127.0.0.1", port),
            vec![bound_item(ORG_A, &seeded.vault, "127.0.0.1", port, true)],
            "GET",
            &url,
        )
    };
    let proxy_url = format!("http://127.0.0.1:{proxy}");
    let attempts = [
        with(base(), "proxy", json!({ "url": proxy_url })),
        with(
            base(),
            "egress",
            json!({ "mode": "proxy", "proxy": proxy_url, "fallback": [] }),
        ),
        with(
            with(base(), "proxy", json!({ "url": proxy_url })),
            "egress",
            json!({ "mode": "proxy", "fallback": [] }),
        ),
    ];
    for attempt in attempts {
        let (code, reply) = exec(&mut device, attempt).await;
        assert_eq!(code.as_deref(), Some("X_HELPER_UNSUPPORTED"), "{reply}");
        assert_eq!(reply["body"]["status"], "refused", "{reply}");
        assert_eq!(target.accepted(), 0, "the call went direct: {reply}");
        assert_eq!(sockets_to(helper.pid(), port), 0);
        assert_eq!(sockets_to(helper.pid(), proxy), 0);
    }
    assert!(helper.stop().await.success());
}
