//! The canonical request names the login of a call's own proxy beside the connection's secret,
//! each by item and version (slice 20), so what a person approves says who carries the call. A
//! batch step is the same call: the same names, the same hash.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

mod proxy_support;

use bma_canon::{RequestContext, SecretRole, SecretUse, http_request};
use bma_redteam::proxies::{Behaviour, Protocol};
use exec_support::item_id;
use proxy_support::{Ask, profiles, world};
use serde_json::{Value, json};

/// The hash of `message`'s `GET` with the secrets `named`, as a person is shown it.
fn hash_with(message: &Value, named: Vec<SecretUse>) -> Option<String> {
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let context = RequestContext {
        org: text(&message["org"]),
        project: text(&message["project"]["id"]),
        connection: text(&message["connection"]["id"]),
        actor: format!("user:{}", text(&message["actor"]["person"])),
        run: None,
        nonce: text(&message["nonce"]),
        exp: message["exp"].as_u64().unwrap(),
        secrets: named,
    };
    let url = text(&message["request"]["url"]);
    let request = http_request(&context, "GET", &url, &[], b"").unwrap();
    Some(request.hash().unwrap().to_hex())
}

fn uses(role: SecretRole, item: u8) -> SecretUse {
    SecretUse::new(role, item_id(item).to_string(), 1)
}

#[tokio::test]
async fn a_proxied_call_and_a_batch_step_name_the_login_and_the_credential() {
    for (name, profile) in profiles() {
        let world = world(&profile).await;
        let _proxy = world.proxy(Protocol::Socks5, true, Behaviour::Normal).await;
        let (own, login) = (uses(SecretRole::Connection, 1), uses(SecretRole::Proxy, 2));
        let (whole, mut keyless, mut open) =
            (Ask::new("socks5"), Ask::new("socks5"), Ask::new("socks5"));
        keyless.target_secret = false;
        open.login = false;
        for (ask, named) in [
            (whole, vec![own.clone(), login.clone()]),
            (keyless, vec![login]),
            (open, vec![own]),
        ] {
            let message = ask.message();
            let result = world.run(&message).await;
            assert_eq!(result.code, None, "{name}: {result:?}");
            assert_eq!(
                result.request_hash,
                hash_with(&message, named.clone()),
                "{name}"
            );
            let step = ask.message();
            let batch = json!({
                "v": 1, "id": exec_support::ulid(), "org": exec_support::ORG,
                "project": exec_support::PROJECT, "steps": [{ "id": "one", "exec": step }],
            });
            let batch = exec_support::bytes(&batch);
            let result = bma_exec::batch::run_json(&world.exec, &batch).await;
            let result = result.steps[0].result.as_ref().unwrap();
            assert_eq!(result.code, None, "{name}: {result:?}");
            assert_eq!(result.request_hash, hash_with(&step, named), "{name}");
        }
    }
}
