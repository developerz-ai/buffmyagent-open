//! The server a stdio call runs on, as one digest that enters the call's canonical request
//! ([`crate::gate::canonical`]): the path of its URL, `mcp+https://stdio-<connection>.invalid/<digest>#<tool>`.
//! An approval signs that request, so a proof for one server configuration releases no other.
//!
//! The digest is the lower-case hex SHA-256 of the RFC 8785 text of
//!
//! ```json
//! { "v": 1, "runner": "npx", "package": "...", "version": "...", "integrity": "...",
//!   "args": ["..."], "install_scripts": false,
//!   "env": [{ "name": "A", "value_sha256": "<hex of the literal>" }, { "name": "B", "secret": true }] }
//! ```
//!
//! with every field exactly as the message carries it and `env` sorted by name. A literal enters
//! only as its hash; a secret only as its name. The cloud builds the same text from the row it
//! sends.

use bma_broker::Refusal;
use bma_canon::{canonicalize_to_bytes, parse_json_text};
use bma_types::Code;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::message::ServerSpec;

/// The hex digest of `server`.
///
/// # Errors
///
/// `X_CANONICAL_INVALID` when the text cannot be canonicalized.
pub fn server_digest(server: &ServerSpec) -> Result<String, Refusal> {
    let mut env: Vec<Value> = server
        .env
        .iter()
        .map(|entry| match &entry.value {
            Some(value) => json!({
                "name": entry.name,
                "value_sha256": hex::encode(Sha256::digest(value.as_bytes())),
            }),
            None => json!({ "name": entry.name, "secret": true }),
        })
        .collect();
    env.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let text = json!({
        "v": 1,
        "runner": server.runner.name(),
        "package": server.package,
        "version": server.version,
        "integrity": server.integrity,
        "args": server.args,
        "install_scripts": server.install_scripts,
        "env": env,
    })
    .to_string();
    let fault =
        |fault: bma_canon::Fault| Refusal::from(Code::CanonicalInvalid).with_cause(fault.field());
    let parsed = parse_json_text(&text, "server").map_err(fault)?;
    let bytes = canonicalize_to_bytes(&parsed, "server").map_err(fault)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}
