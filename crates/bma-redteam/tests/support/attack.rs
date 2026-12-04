//! `exec` bodies an attacker in the cloud could send: any person, any connection row, any URL,
//! fields the message does not have. Made-up values only.

use bma_vault::hpke::PublicKeyBytes;
use bma_vault::{Injection, ItemBinding};
use serde_json::{Value, json};

use super::exec::{CONNECTION, ITEM, PERSON, PROJECT, nonce, now, sealed, ulid};
use super::node::{Device, envelope};

/// The helper's owner: the person whose passkey [`super::seed::pin`] pins at enrolment.
pub const OWNER: &str = PERSON;
/// A teammate in the same org.
pub const MATE: &str = "0192f0c0-4444-7000-8000-000000000009";

/// A sealed bearer item of `org`, bound to `host:port`.
pub fn bound_item(
    org: &str,
    vault: &PublicKeyBytes,
    host: &str,
    port: u16,
    allow_private: bool,
) -> Value {
    let binding = ItemBinding {
        hosts: vec![host.into()],
        ports: vec![port],
        allow_private,
        database: None,
    };
    let value = format!("{}-{}-{}", "not", "a-real-token", std::process::id());
    sealed(org, vault, value.as_bytes(), binding, Injection::Bearer)
}

/// The connection row of an item bound to `host:port`.
pub fn secret_row(host: &str, port: u16) -> Value {
    json!({
        "id": CONNECTION, "kind": "http", "scope": {},
        "hosts": [host], "ports": [port],
        "secret": { "reference": "bma://api-key", "item": ITEM, "fallback": [], "revoked": false, "expires_at": null }
    })
}

/// A connection row with no secret: its hosts come from the cloud alone.
pub fn plain_row(hosts: &[&str], ports: &[u16], open: bool) -> Value {
    json!({
        "id": CONNECTION, "kind": "http", "scope": {},
        "hosts": hosts, "ports": ports, "open": open, "secret": null
    })
}

/// An `exec` of `method url` on `connection` for `org`, asked by `person` with an api token.
pub fn call(
    org: &str,
    person: &str,
    connection: Value,
    items: Vec<Value>,
    method: &str,
    url: &str,
) -> Value {
    json!({
        "v": 1, "id": ulid(), "org": org,
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": { "person": person, "agent": null, "client": null, "run": null, "token_kind": "api" },
        "connection": connection,
        "items": items,
        "request": { "method": method, "url": url, "headers": [], "body_b64": null },
        "limits": {},
        "nonce": nonce(),
        "exp": now() + 300
    })
}

/// `call` with `value` set at the top-level field `name`.
pub fn with(mut call: Value, name: &str, value: Value) -> Value {
    call[name] = value;
    call
}

/// Sends `exec` and returns the result's code (`None` when it ran) and the whole reply.
pub async fn exec(device: &mut Device, call: Value) -> (Option<String>, Value) {
    let reply = device.request(envelope("exec", call)).await;
    let code = reply["body"]["code"]
        .as_str()
        .or_else(|| reply["code"].as_str())
        .map(str::to_owned);
    (code, reply)
}
