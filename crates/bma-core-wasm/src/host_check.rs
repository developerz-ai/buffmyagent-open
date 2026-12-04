//! The setup page's host check (plan 104 slice 27, point 10), exported from this module because
//! it is the one that carries the broker's host parser: a page that shows a host before a person
//! types a key runs the text through the same code the binding will be matched with.

use wasm_bindgen::prelude::*;

/// Checks a host pattern as a setup page shows it and answers it unchanged: the pattern the
/// binding will hold (`bma_broker::check_shown_host`).
///
/// # Errors
///
/// `X_HOST_URL_INVALID` for text that is not a host pattern, that is not its own normalized form
/// (an upper-case letter, a trailing dot, a Unicode spelling in place of its `xn--` form), or
/// that has a label of mixed scripts.
#[wasm_bindgen]
pub fn check_host(shown: &str) -> Result<String, JsError> {
    bma_broker::check_shown_host(shown).map_err(|code| JsError::new(code.as_str()))
}
