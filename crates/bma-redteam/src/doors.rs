//! The doors of a sidecar that use a secret for a call: the call itself, a step of a batch, and the
//! test call of a secret. One call through each, and what came of it, read the same way: an answer
//! that has no code is not yet a call that ran.

// Test support compiled as a library module: it panics on a broken fixture, as a test does.
#![allow(clippy::panic)]

use bma_sidecar::testing::PROJECT;
use serde_json::{Value, json};

/// Their paths.
pub const DOORS: [&str; 3] = ["/v1/exec", BATCH, "/v1/vault/test"];

const BATCH: &str = "/v1/exec/batch";

/// `call` as `door` takes it. A batch has an id of its own, made from `n`: use each once.
#[must_use]
pub fn through(door: &str, call: &Value, n: u64) -> Value {
    match door {
        "/v1/exec" => call.clone(),
        BATCH => json!({
            "v": 1, "id": format!("02{n:024}"), "org": call["org"], "project": PROJECT,
            "steps": [{ "id": "a", "exec": call }],
        }),
        _ => json!({ "call": call }),
    }
}

/// `Ok` when `answer` of `door` says that the call ran, of a batch both the batch and its step;
/// else the code it was refused with.
///
/// # Errors
///
/// The refusal's code.
///
/// # Panics
///
/// When the answer says neither.
pub fn outcome(door: &str, answer: &Value) -> Result<(), String> {
    let of_the_call = if door == BATCH {
        &answer["steps"][0]["result"]
    } else {
        answer
    };
    let codes = [&of_the_call["code"], &answer["code"]];
    if let Some(code) = codes.into_iter().find_map(Value::as_str) {
        return Err(code.to_owned());
    }
    let ran = |said: &Value| said["status"] == "ok";
    assert!(
        ran(answer) && ran(of_the_call),
        "{door}: neither ran nor was refused: {answer}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_without_a_code_is_no_call_that_ran() {
        let step =
            |status: &str| json!({ "status": "ok", "steps": [{ "result": { "status": status } }] });
        assert_eq!(outcome("/v1/exec", &json!({ "status": "ok" })), Ok(()));
        assert_eq!(outcome(BATCH, &step("ok")), Ok(()));
        for (door, answer) in [
            ("/v1/exec", Value::Null),
            ("/v1/exec", json!({ "status": "refused" })),
            (BATCH, json!({ "status": "refused", "steps": [] })),
            (BATCH, json!({ "status": "ok", "steps": [] })),
            (BATCH, step("needs_decision")),
        ] {
            let said = std::panic::catch_unwind(|| outcome(door, &answer));
            assert!(said.is_err(), "{door}: {answer}");
        }
    }

    #[test]
    fn a_batch_that_was_refused_whole_or_in_its_step_has_the_code() {
        let whole = json!({ "status": "refused", "code": "X_A", "steps": [] });
        let step = json!({ "status": "ok", "steps": [{ "result": { "code": "X_B" } }] });
        assert_eq!(outcome(BATCH, &whole), Err("X_A".to_owned()));
        assert_eq!(outcome(BATCH, &step), Err("X_B".to_owned()));
    }
}
