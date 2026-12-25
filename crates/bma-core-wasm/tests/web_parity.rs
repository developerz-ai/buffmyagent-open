//! What the browser core shares with the native executor, in headless Chrome: the table of
//! `parity/cases.json`, whose native half is `crates/bma-redteam/tests/browser_parity.rs`; and
//! the two things only a browser can lack, a store that persists and a way to end a call.
#![cfg(all(test, target_arch = "wasm32"))]
// clippy does not see a `wasm_bindgen_test` as a test, so the test allowances are named here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../../tests/support/json_objects.rs"]
mod json_objects;
mod parity;
mod web_support;

use bma_vault::Injection;
use serde_json::Value;
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;
use web_support::world::{canary, received, run, world, world_with};

wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

/// The browser half of the table the native executor answers in
/// `crates/bma-redteam/tests/browser_parity.rs`.
#[wasm_bindgen_test]
async fn the_browser_core_answers_the_shared_table() {
    for case in parity::cases() {
        let (inject, value) = case.sealed();
        let world = world_with(&value, inject, &JsValue::TRUE).await;
        match case.answer() {
            Some((encoding, start)) => web_support::set_encoded(encoding, start.to_vec()),
            None => web_support::set_mode("ok"),
        }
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
fn an_object_stays_an_object_whatever_its_keys_are_called() {
    json_objects::stay_objects();
}
