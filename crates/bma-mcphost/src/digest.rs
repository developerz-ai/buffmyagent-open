//! The server a stdio call runs on, as one digest that enters the call's canonical request
//! ([`crate::gate::canonical`]): the path of its URL, `mcp+https://stdio-<connection>.invalid/<digest>#<tool>`.
//! An approval signs that request, so a proof for one server configuration releases no other.
//!
//! The digest is the lower-case hex SHA-256 of the RFC 8785 text of
//!
//! ```json
//! { "v": 1, "runner": "npx", "package": "...", "version": "...", "integrity": "...",
//!   "args": ["..."], "install_scripts": false,
//!   "env": [{ "name": "A", "value_sha256": "<hex of the literal>" },
//!           { "name": "B", "secret": true, "item": "<sealed item uuid>" }] }
//! ```
//!
//! with `"sandbox": "fs"` or `"fs_nonet"` beside them for a server that is to be kept to one
//! (`105/12`): an approval for that server releases no call to the same one kept less close. The text
//! has every field exactly as the message carries it and `env` sorted by name ([`crate::var`]).
//! A literal enters only as its hash; a secret as its name and the sealed item it is (not the
//! item's version, so a rotation keeps an approval in progress valid). The cloud builds the same
//! text from the row it sends.

use bma_broker::Refusal;
use bma_canon::{canonicalize_to_bytes, parse_json_text};
use bma_sandbox::Mode;
use bma_types::Code;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::message::ServerSpec;
use crate::var::Var;

/// The hex digest of `server`.
///
/// # Errors
///
/// `X_CANONICAL_INVALID` when the text cannot be canonicalized.
pub fn server_digest(server: &ServerSpec) -> Result<String, Refusal> {
    let mut env: Vec<Value> = server
        .env
        .iter()
        .map(|entry| Var::of(entry).digest_entry())
        .collect();
    env.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let mut text = json!({
        "v": 1,
        "runner": server.runner.name(),
        "package": server.package,
        "version": server.version,
        "integrity": server.integrity,
        "args": server.args,
        "install_scripts": server.install_scripts,
        "env": env,
    });
    let mode = server.mode()?;
    if mode != Mode::None {
        text["sandbox"] = mode.name().into();
    }
    let text = text.to_string();
    let fault =
        |fault: bma_canon::Fault| Refusal::from(Code::CanonicalInvalid).with_cause(fault.field());
    let parsed = parse_json_text(&text, "server").map_err(fault)?;
    let bytes = canonicalize_to_bytes(&parsed, "server").map_err(fault)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}
