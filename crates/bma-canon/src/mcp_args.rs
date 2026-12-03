//! `body_sha256` of an MCP request: the canonical bytes of the call's `arguments`. The executor
//! sends exactly these bytes upstream, so the number that was signed is the number that is sent.

use crate::fault::{Fault, refuse};
use crate::jcs::{Json, canonicalize_to_bytes};
use crate::json_text::read_raw;
use crate::parts::Sha256Hex;
use crate::path::Path;
use crate::raw::{first_lone_surrogate, js_key_order, lossy};

/// The largest size an MCP number may have: past it, a double no longer holds every integer.
pub const MAX_SAFE_NUMBER: f64 = 9_007_199_254_740_991.0;

/// The acceptance rule for MCP argument numbers, on the parsed double: finite, and size at most
/// 9007199254740991. Everything else is refused whatever its spelling (`9007199254740993`,
/// `1e21`, `1e400`): the caller sends a string.
///
/// # Errors
///
/// The first number out of range, members walked in ECMAScript key order.
pub fn assert_mcp_numbers(value: &Json, field: &str) -> Result<(), Fault> {
    check_numbers(value, &Path::Root(field))
}

fn check_numbers(value: &Json, path: &Path<'_>) -> Result<(), Fault> {
    match value {
        Json::Number(number) if !number.is_finite() || number.abs() > MAX_SAFE_NUMBER => {
            Err(path.fault("number is out of the safe range"))
        }
        Json::Array(items) => items
            .iter()
            .enumerate()
            .try_for_each(|(index, item)| check_numbers(item, &Path::Index(path, index))),
        Json::Object(members) => js_key_order(members)
            .into_iter()
            .try_for_each(|(key, member)| check_numbers(member, &Path::Key(path, key))),
        Json::Null | Json::Bool(_) | Json::Number(_) | Json::String(_) => Ok(()),
    }
}

/// The canonical bytes of an MCP call's `arguments`, a JSON object.
///
/// # Errors
///
/// Arguments that are not an object, a number out of the safe range, or a value with no
/// canonical form.
pub fn mcp_arguments_bytes(arguments: &Json) -> Result<Vec<u8>, Fault> {
    if !matches!(arguments, Json::Object(_)) {
        return refuse("arguments", "MCP arguments are a JSON object");
    }
    assert_mcp_numbers(arguments, "arguments")?;
    canonicalize_to_bytes(arguments, "arguments")
}

/// `body_sha256` of an MCP request, from the parsed arguments.
///
/// # Errors
///
/// As [`mcp_arguments_bytes`].
pub fn mcp_body_sha256(arguments: &Json) -> Result<Sha256Hex, Fault> {
    mcp_arguments_bytes(arguments).map(|bytes| Sha256Hex::of(&bytes))
}

/// The canonical bytes of MCP arguments given as JSON text. The checks run in the reference's
/// order: syntax and duplicate keys, the object shape, the number range, then lone surrogates.
///
/// # Errors
///
/// As [`crate::parse_json_text`] and [`mcp_arguments_bytes`].
pub fn mcp_arguments_bytes_of_text(arguments_json: &str) -> Result<Vec<u8>, Fault> {
    let raw = read_raw(arguments_json, "arguments")?;
    let arguments = lossy(&raw);
    if !matches!(arguments, Json::Object(_)) {
        return refuse("arguments", "MCP arguments are a JSON object");
    }
    assert_mcp_numbers(&arguments, "arguments")?;
    if let Some(fault) = first_lone_surrogate(&raw, "arguments") {
        return Err(fault);
    }
    canonicalize_to_bytes(&arguments, "arguments")
}

/// `body_sha256` of an MCP request, from the arguments as JSON text.
///
/// # Errors
///
/// As [`mcp_arguments_bytes_of_text`].
pub fn mcp_body_sha256_of_text(arguments_json: &str) -> Result<Sha256Hex, Fault> {
    mcp_arguments_bytes_of_text(arguments_json).map(|bytes| Sha256Hex::of(&bytes))
}
