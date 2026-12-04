//! What the key store holds, read the way a test checks the vault's promises: object names under
//! a prefix, the pointer of a secret as `GET /v1/vault/active` answers it, and the property every
//! case of the managed family ends on, "the pointer names a key object that exists".
//!
//! The app never reads the key store; the test does, through a replica's own handle on the fake.

// Test support compiled as a library module: it panics on a broken fixture, as a test does.
#![allow(clippy::expect_used, clippy::panic)]
use bma_keysvc::KeyService;
use bma_sidecar::testing::Sidecar;
use bma_types::{ItemId, OrgId};
use bma_vault::managed::ManagedAddress;
use serde_json::Value;

/// The names of every object under `prefix`, sorted.
///
/// # Panics
///
/// When the fake key store does not answer: the fixture is broken.
#[must_use]
pub fn names(on: &Sidecar, prefix: &str) -> Vec<String> {
    let listed = KeyService::list(on.keys.as_ref(), prefix).expect("the key store lists");
    let mut names: Vec<String> = listed.iter().map(|l| l.name.as_str().to_owned()).collect();
    names.sort();
    names
}

/// The data key objects of one secret, every version.
#[must_use]
pub fn data_keys(on: &Sidecar, org: OrgId, secret: ItemId) -> Vec<String> {
    names(on, &format!("dk/{org}/{secret}/"))
}

/// The name of the data key object `dk_id` of `at`.
#[must_use]
pub fn data_key_name(at: ManagedAddress, dk_id: &str) -> String {
    format!("dk/{}/{}/{}/{dk_id}", at.org, at.secret, at.version)
}

/// The pointer of a secret as the app reads it (`GET /v1/vault/active`): `{ version, dk_id,
/// aad_sha256, state }`, or `None` when nothing was ever activated.
///
/// # Panics
///
/// When the route does not answer `ok`: the pointer read is the reconcile job's ground truth.
pub async fn pointer(on: &Sidecar, org: OrgId, secret: ItemId) -> Option<Value> {
    let path = format!("/v1/vault/active?org={org}&secret={secret}");
    let (_, answer) = on.get(&path).await;
    assert_eq!(answer["status"], "ok", "GET active: {answer}");
    let pointer = answer["result"]["pointer"].clone();
    (!pointer.is_null()).then_some(pointer)
}

/// Whether `pointer` names exactly the candidate `dk_id` at `version`, active.
#[must_use]
pub fn names_candidate(pointer: Option<&Value>, version: u64, dk_id: &str) -> bool {
    pointer
        .is_some_and(|p| p["state"] == "active" && p["version"] == version && p["dk_id"] == dk_id)
}

/// The property no order of calls may break: an active pointer names a key object that exists.
///
/// # Panics
///
/// When it names a key that is gone: the case failing.
pub async fn assert_pointer_names_a_live_key(on: &Sidecar, org: OrgId, secret: ItemId) {
    let Some(pointer) = pointer(on, org, secret).await else {
        return;
    };
    if pointer["state"] != "active" {
        return;
    }
    let version = pointer["version"].as_u64().expect("a version");
    let at = ManagedAddress {
        org,
        secret,
        version,
    };
    let key = data_key_name(at, pointer["dk_id"].as_str().expect("a dk id"));
    assert!(
        data_keys(on, org, secret).contains(&key),
        "the pointer names {key}, which is gone"
    );
}
