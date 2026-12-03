//! A batch step carries `egress` and `proxy` like a single call (slices 19 and 20): each step
//! is a whole `ExecRequest`, admitted and sent through the same proxy path. A step whose proxy
//! is down fails closed and is never sent direct.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

mod proxy_support;

use bma_exec::batch::run_json;
use bma_exec::{ExecFlag, Outcome};
use bma_redteam::proxies::{Behaviour, Protocol};
use bma_types::Code;
use proxy_support::{Ask, DIRECT, TUNNELLED, has_flag, profiles, world};
use serde_json::json;

#[tokio::test]
async fn proxy_batch_steps_go_through_their_own_proxy_and_fail_closed() {
    for (name, profile) in profiles() {
        let world = world(&profile).await;
        let proxy = world.proxy(Protocol::Socks5, true, Behaviour::Normal).await;
        world
            .net
            .answer("proxy-down.example.com", &[&["23.0.0.11"]]);
        let through = Ask::new("socks5").message();
        let mut down = Ask::new("socks5");
        down.proxy = Some((
            proxy_support::PROXY_ID.into(),
            "proxy-down.example.com".into(),
        ));
        let batch = json!({
            "v": 1,
            "id": exec_support::ulid(),
            "org": exec_support::ORG,
            "project": exec_support::PROJECT,
            "steps": [
                { "id": "through", "exec": through },
                { "id": "down", "exec": down.message() },
            ],
        });
        let result = run_json(&world.exec, &exec_support::bytes(&batch)).await;
        let step = |id: &str| result.steps.iter().find(|step| step.id == id).unwrap();
        let through = step("through");
        assert_eq!(through.outcome, Outcome::Done, "{name}: {result:?}");
        let answer = through.result.as_ref().unwrap();
        assert_eq!(answer.code, None, "{name}: {answer:?}");
        assert!(has_flag(answer, ExecFlag::ViaProxy), "{name}");
        let down = step("down").result.as_ref().unwrap();
        assert_eq!(
            down.code,
            Some(Code::HostProxyUnreachable),
            "{name}: {down:?}"
        );
        assert_eq!(proxy.connections(), 1, "{name}");
        assert_eq!(world.target.sources(), [TUNNELLED], "{name}");
        assert_eq!(world.target.connections_from(DIRECT), 0, "{name}");
    }
}
