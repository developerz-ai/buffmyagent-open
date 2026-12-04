//! `exec` bodies with sealed items, as the cloud would relay them. Made-up values only.

use std::str::FromStr;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, Ordering};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_daemon::trust::{Writers, writer_text};
use bma_types::{ItemId, OrgId};
use bma_vault::hpke::PublicKeyBytes;
use bma_vault::{
    Content, Injection, ItemAddress, ItemBinding, ItemPlain, OsRandom, SecretValue, UserVaultKey,
    write_version,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub const PROJECT: &str = "0192f0c0-2222-7000-8000-000000000002";
pub const CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000003";
pub const PERSON: &str = "0192f0c0-4444-7000-8000-000000000004";
pub const AGENT: &str = "0192f0c0-6666-7000-8000-000000000006";
pub const ITEM: &str = "0192f0c0-7777-7000-8000-000000000001";

/// The person who writes every item.
pub static WRITER: LazyLock<UserVaultKey> =
    LazyLock::new(|| UserVaultKey::generate(&mut OsRandom).unwrap());

/// `writers.json` trusting [`WRITER`].
pub fn writers() -> Writers {
    Writers {
        trusted: vec![writer_text(&WRITER.public().signing)],
        revoked: Vec::new(),
    }
}

static NEXT: AtomicU32 = AtomicU32::new(0);

pub fn ulid() -> String {
    format!(
        "01JDZ8Y4W6T3V5Q2N7K9{:06}",
        NEXT.fetch_add(1, Ordering::SeqCst)
    )
}

pub fn nonce() -> String {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    URL_SAFE_NO_PAD.encode([n.to_be_bytes(), [7; 4], [9; 4], [1; 4]].concat())
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A sealed item [`ITEM`] of `org` holding `value`, wrapped to `vault`.
pub fn sealed(
    org: &str,
    vault: &PublicKeyBytes,
    value: &[u8],
    binding: ItemBinding,
    inject: Injection,
) -> Value {
    sealed_as(ITEM, org, vault, value, binding, inject)
}

/// A sealed item `id` of `org` holding `value`, wrapped to `vault`: a second item of one call.
pub fn sealed_as(
    id: &str,
    org: &str,
    vault: &PublicKeyBytes,
    value: &[u8],
    binding: ItemBinding,
    inject: Injection,
) -> Value {
    let plain = ItemPlain {
        content: Content::Value(SecretValue::new(Zeroizing::new(value.to_vec())).unwrap()),
        binding,
        inject,
        tags: vec!["prod".into()],
        created_by: PERSON.into(),
        created_at: 1_893_456_000,
    };
    let item = ItemId::from_str(id).unwrap();
    let address = ItemAddress {
        org: OrgId::from_str(org).unwrap(),
        item,
        version: 1,
    };
    let version = write_version(&WRITER, &address, &plain, &[*vault], &mut OsRandom).unwrap();
    json!({
        "item_id": id, "version": 1, "vault": "private",
        "ciphertext": URL_SAFE_NO_PAD.encode(&version.ciphertext),
        "wrap": URL_SAFE_NO_PAD.encode(&version.wraps[0]),
        "signer": URL_SAFE_NO_PAD.encode(version.signer),
        "signature": URL_SAFE_NO_PAD.encode(&version.signature),
    })
}

/// A SQL login item for `user` at `127.0.0.1:port/database`.
pub fn sql_login(
    org: &str,
    vault: &PublicKeyBytes,
    port: u16,
    database: &str,
    user: &str,
    password: &str,
) -> Value {
    let value = json!({ "user": user, "password": password }).to_string();
    let binding = ItemBinding {
        hosts: vec!["127.0.0.1".into()],
        ports: vec![port],
        allow_private: true,
        database: Some(database.into()),
    };
    sealed(
        org,
        vault,
        value.as_bytes(),
        binding,
        Injection::SqlPassword,
    )
}

/// A `sql` exec of `sql` on org `org`, by an `agent` token (`agent: true`) or an `api` one.
pub fn sql_exec(org: &str, item: Value, port: u16, sql: &str, agent: bool) -> Value {
    let actor = if agent {
        json!({ "person": PERSON, "agent": AGENT, "client": null, "run": null, "token_kind": "agent" })
    } else {
        json!({ "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" })
    };
    json!({
        "v": 1, "id": ulid(), "org": org,
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": actor,
        "connection": {
            "id": CONNECTION, "kind": "sql", "scope": { "mode": "write" },
            "hosts": ["127.0.0.1"], "ports": [port],
            "secret": { "reference": "bma://db-login", "item": ITEM, "fallback": [], "revoked": false, "expires_at": null }
        },
        "items": [item],
        "request": { "dialect": "postgres", "sql": sql, "params": [], "max_rows": null },
        "limits": {},
        "nonce": nonce(),
        "exp": now() + 300
    })
}

/// An `http` exec of `method url` on a connection bound to `127.0.0.1:port`, with `secret`
/// injected as a bearer.
pub fn http_exec(
    org: &str,
    vault: &PublicKeyBytes,
    port: u16,
    secret: &[u8],
    method: &str,
    url: &str,
    body: Option<&[u8]>,
) -> Value {
    let binding = ItemBinding {
        hosts: vec!["127.0.0.1".into()],
        ports: vec![port],
        allow_private: true,
        database: None,
    };
    let item = sealed(org, vault, secret, binding, Injection::Bearer);
    json!({
        "v": 1, "id": ulid(), "org": org,
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": { "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" },
        "connection": {
            "id": CONNECTION, "kind": "http", "scope": {},
            "hosts": ["127.0.0.1"], "ports": [port],
            "secret": { "reference": "bma://api-key", "item": ITEM, "fallback": [], "revoked": false, "expires_at": null }
        },
        "items": [item],
        "request": { "method": method, "url": url, "headers": [], "body_b64": body.map(|b| URL_SAFE_NO_PAD.encode(b)) },
        "limits": {},
        "nonce": nonce(),
        "exp": now() + 300
    })
}
