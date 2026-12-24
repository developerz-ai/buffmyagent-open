//! The browser core in headless Chrome: `wasm-pack test --headless --chrome crates/bma-core-wasm`
//! (104/23). The device key is a real non-extractable WebCrypto key; the network is a `fetch`
//! double on the global object (see `web_support`), so "the bound server" is what the double
//! recorded, and a redirect is what the browser answers to `redirect: "manual"`. That a real
//! browser never follows a redirect under that mode is the browser's behaviour.
//!
//! Zeroization is not asserted by scanning linear memory: the injected header value and the
//! response chunks pass through buffers that are freed without being wiped (`http::HeaderValue`,
//! the pipe's decode buffer), natively as here, so a scan would find freed copies whatever this
//! crate does. The secret's own buffers (`SecretBytes`, the vault's item key) zeroize on drop.
#![cfg(all(test, target_arch = "wasm32"))]
// clippy does not see a `wasm_bindgen_test` as a test, so the test allowances are named here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod parity;
mod web_support;

use std::cell::Cell;

use bma_core_wasm::Core;
use bma_vault::Injection;
use serde_json::Value;
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::wasm_bindgen_test;
use web_support::{BOUND, NOW};

wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

thread_local! {
    static SERIAL: Cell<u32> = const { Cell::new(0) };
}

/// The canary, assembled at run time: never a constant in the module's data.
fn canary() -> String {
    ["can", "ary-", "wasm-", "7f3e9a"].concat()
}

/// A change to the base request.
type Edit = Box<dyn FnOnce(&mut Value)>;

struct World {
    core: Core,
    item: Value,
}

async fn world(secret: &str) -> World {
    world_with(secret.as_bytes(), Injection::Bearer, &JsValue::TRUE).await
}

/// A core whose host states `persistent` of its nonce store, and `value` sealed for `inject`.
async fn world_with(value: &[u8], inject: Injection, persistent: &JsValue) -> World {
    web_support::install_world();
    let device = web_support::make_device().await;
    let public = web_support::device_public(&device);
    let writer = web_support::writer();
    let host = web_support::make_host(&device, (NOW * 1000) as f64, persistent);
    let config = web_support::config(&public, &writer, &parity::gates());
    let core = Core::new(host, &config).unwrap();
    let item = web_support::sealed(&writer, &public, value, inject);
    World { core, item }
}

async fn run(world: &World, edit: impl FnOnce(&mut Value)) -> (Value, String) {
    let serial = SERIAL.with(|s| {
        s.set(s.get() + 1);
        s.get()
    });
    let mut request =
        web_support::request(serial, &format!("https://{BOUND}/v1/items"), &world.item);
    edit(&mut request);
    let answered = JsFuture::from(world.core.run(request.to_string()))
        .await
        .unwrap();
    let text = answered.as_string().unwrap();
    (serde_json::from_str(&text).unwrap(), text)
}

fn received() -> Vec<Value> {
    serde_json::from_str(&web_support::received_json()).unwrap()
}

#[wasm_bindgen_test]
async fn every_unbound_host_form_is_refused_before_fetch_is_called() {
    let world = world(&canary()).await;
    web_support::set_mode("ok");
    let list: Value = serde_json::from_str(include_str!(
        "../../bma-broker/tests/support/unbound_hosts.json"
    ))
    .unwrap();
    assert_eq!(list["bound"], BOUND);
    for url in list["urls"].as_array().unwrap() {
        let url = url.as_str().unwrap();
        let (result, _) = run(&world, |r| r["request"]["url"] = Value::from(url)).await;
        assert_ne!(result["status"], "ok", "{url}: {result}");
        assert!(result["code"].is_string(), "{url}: {result}");
        assert!(received().is_empty(), "{url} reached fetch");
    }
    // The list is not vacuous: the bound host itself is fetched.
    let (result, _) = run(&world, |_| {}).await;
    assert_eq!(result["code"], Value::Null, "{result}");
    assert_eq!(received().len(), 1);
}

#[wasm_bindgen_test]
async fn a_redirect_from_the_bound_host_is_refused_and_its_target_sees_nothing() {
    let world = world(&canary()).await;
    web_support::set_mode("redirect");
    let (result, _) = run(&world, |_| {}).await;
    assert_eq!(result["code"], "X_HOST_REDIRECT_UNBOUND", "{result}");
    let calls = received();
    assert_eq!(calls.len(), 1, "only the bound host was asked");
    assert_eq!(calls[0]["url"], format!("https://{BOUND}/v1/items"));
    assert_eq!(calls[0]["redirect"], "manual");
    assert_eq!(calls[0]["credentials"], "omit");
    assert_eq!(calls[0]["cache"], "no-store");
    assert_eq!(calls[0]["referrerPolicy"], "no-referrer");
    assert_eq!(calls[0]["signal"], true);
}

#[wasm_bindgen_test]
async fn sql_a_proxy_and_private_targets_name_the_missing_capability() {
    let world = world(&canary()).await;
    web_support::set_mode("ok");
    let cases: [(&str, Edit); 4] = [
        (
            "kinds",
            Box::new(|r| {
                r["connection"]["kind"] = "sql".into();
                r["request"] = serde_json::json!({ "dialect": "postgres", "sql": "select 1" });
            }),
        ),
        (
            "proxy_hop",
            Box::new(|r| {
                r["egress"] = serde_json::json!({ "mode": "proxy" });
                r["proxy"] = serde_json::json!({
                    "id": "0192f0c0-5555-7000-8000-000000000005", "kind": "http_connect",
                    "host": "proxy.example.net", "port": 443, "tls_to_proxy": true
                });
            }),
        ),
        (
            "private_targets",
            Box::new(|r| {
                r["request"]["url"] = "https://printer.local/v1".into();
                r["connection"]["hosts"] = serde_json::json!(["printer.local"]);
            }),
        ),
        (
            "private_targets",
            Box::new(|r| {
                r["request"]["url"] = "https://10.0.0.7/v1".into();
                r["connection"]["hosts"] = serde_json::json!(["10.0.0.7"]);
            }),
        ),
    ];
    for (row, edit) in cases {
        let (result, _) = run(&world, edit).await;
        assert_eq!(result["code"], "X_HELPER_UNSUPPORTED", "{row}: {result}");
        assert_eq!(result["meta"]["capability"], row, "{result}");
    }
    assert!(received().is_empty());
}

#[wasm_bindgen_test]
async fn plain_form_values_beside_a_single_value_or_no_secret_are_refused() {
    let world = world(&canary()).await;
    web_support::set_mode("ok");
    let cases: [(&str, Edit); 2] = [
        (
            "X_SECRET_BINDING_MISMATCH",
            Box::new(|r| r["connection"]["fields"] = serde_json::json!({ "account": "acme" })),
        ),
        (
            "X_BROKER_REQUEST_INVALID",
            Box::new(|r| {
                r["connection"]["fields"] = serde_json::json!({ "account": "acme" });
                r["connection"]["secret"] = Value::Null;
            }),
        ),
    ];
    for (code, edit) in cases {
        let (result, _) = run(&world, edit).await;
        assert_eq!(result["code"], code, "{result}");
    }
    assert!(received().is_empty());
}

/// The browser half of the table the native executor answers in
/// `crates/bma-redteam/tests/browser_parity.rs`.
#[wasm_bindgen_test]
async fn the_browser_core_answers_the_shared_table() {
    for case in parity::cases() {
        let (inject, value) = case.sealed();
        let world = world_with(&value, inject, &JsValue::TRUE).await;
        web_support::set_mode(if case.unknown_encoding() {
            "unknown_encoding"
        } else {
            "ok"
        });
        let (result, _) = run(&world, |request| case.edit(request)).await;
        case.judge(&result, received().len());
    }
}

/// An approval that parses, for a call no rule gates: with a store that persists it is judged
/// (and spent), without one the call is refused before that.
#[wasm_bindgen_test]
async fn a_store_that_forgets_takes_no_approval() {
    let proof = serde_json::json!({
        "v": 1, "kind": "request", "canonical": "{}", "signatures": [], "quorum": 1
    });
    for persistent in [
        JsValue::FALSE,
        JsValue::UNDEFINED,
        JsValue::from_str("true"),
    ] {
        let world = world_with(canary().as_bytes(), Injection::Bearer, &persistent).await;
        web_support::set_mode("ok");
        let (result, _) = run(&world, |r| r["approval"] = proof.clone()).await;
        assert_eq!(result["code"], "X_HELPER_APPROVAL_REFUSED", "{result}");
        assert!(received().is_empty());
        // A call without an approval runs: it needs no such record.
        let (result, _) = run(&world, |_| {}).await;
        assert_eq!(result["code"], Value::Null, "{result}");
    }
    let world = world(&canary()).await;
    web_support::set_mode("ok");
    let (result, _) = run(&world, |r| r["approval"] = proof.clone()).await;
    assert_eq!(result["code"], Value::Null, "{result}");
    // Spent: the same nonce releases nothing again.
    let (result, _) = run(&world, |r| r["approval"] = proof.clone()).await;
    assert_eq!(result["code"], "X_HELPER_APPROVAL_REFUSED", "{result}");
    assert_eq!(received().len(), 1);
}

#[wasm_bindgen_test]
async fn a_browser_that_cannot_end_a_call_in_time_sends_none() {
    let world = world(&canary()).await;
    web_support::set_mode("ok");
    web_support::set_timeout_support(false);
    let (result, _) = run(&world, |_| {}).await;
    web_support::set_timeout_support(true);
    assert_ne!(result["status"], "ok", "{result}");
    assert!(result["code"].is_string(), "{result}");
    assert!(received().is_empty());
    let (result, _) = run(&world, |_| {}).await;
    assert_eq!(result["code"], Value::Null, "{result}");
}

#[wasm_bindgen_test]
async fn the_canary_reaches_only_the_bound_server() {
    let secret = canary();
    let world = world(&secret).await;
    web_support::set_mode("ok");
    let (result, text) = run(&world, |_| {}).await;
    assert_eq!(result["code"], Value::Null, "{result}");
    // The bound server received it, injected.
    let calls = received();
    assert_eq!(calls.len(), 1);
    let sent = calls[0]["headers"].to_string();
    assert!(sent.contains(&format!("Bearer {secret}")), "{sent}");
    // It echoed it back in a header and the body: the result holds neither.
    assert!(!text.contains(&secret), "{text}");
    assert!(result["redactions"].as_u64().unwrap() >= 2, "{result}");
    // Nowhere else: console, messages, storage, anything reachable from the global object.
    assert!(!web_support::logged_json().contains(&secret));
    assert!(!web_support::messages_json().contains(&secret));
    let stored = js_sys::JSON::stringify(
        &js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("chrome")).unwrap(),
    )
    .unwrap();
    assert!(!String::from(stored).contains(&secret));
    assert!(!web_support::reachable_contains(&secret, 6));
    // The walk is not blind: a copy planted where it looks is found.
    let global = js_sys::global();
    let plant = JsValue::from_str("planted");
    js_sys::Reflect::set(&global, &plant, &JsValue::from_str(&secret)).unwrap();
    assert!(web_support::reachable_contains(&secret, 6));
    js_sys::Reflect::delete_property(&global, &plant).unwrap();
}

#[wasm_bindgen_test]
fn the_setup_pages_host_check_is_the_bindings_parser() {
    use bma_core_wasm::check_host;
    for shown in ["api.example.com", "*.example.com", "xn--mnchen-3ya.example"] {
        assert_eq!(check_host(shown).ok().as_deref(), Some(shown), "{shown}");
    }
    // Upper case, a trailing dot, a full-width dot, a bare wildcard, and a label that mixes
    // Latin and Cyrillic letters (`exаmple` with a Cyrillic `а`, as its A-label).
    for shown in [
        "API.example.com",
        "api.example.com.",
        "api.exam\u{3002}ple.com",
        "*",
        "xn--exmple-4nf.com",
    ] {
        assert!(check_host(shown).is_err(), "{shown}");
    }
}
