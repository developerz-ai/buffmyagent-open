//! Browser bindings of the managed vault's entry (104/25), wasm32 only. The page verifies the
//! entry key's certificate against the root shipped in its bundle and seals what the person typed
//! to that key. Nothing here returns a secret: the one output is the sealed entry.
//!
//! The browser's check is only as good as the code the app serves; native clients pin the root
//! themselves (`docs/trust.md`).

use bma_canon::Json;
use bma_types::Code;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::managed::json::{members, parse, sorted_set, strings};
use crate::managed::plain::new_entry_nonce;
use crate::managed::{
    EntryInfo, EntryPublic, ManagedAddress, ManagedContent, ManagedPlain, SignedCertificate,
    SignedGates, seal_entry,
};
use crate::plain::{ItemBinding, SecretValue};
use crate::plain_read;
use crate::random::OsRandom;
use crate::wasm::{address, refuse};

pub(crate) fn verified(
    certificate_json: &str,
    root: &[u8],
    now: u64,
) -> Result<EntryPublic, JsError> {
    let root: [u8; 32] = root
        .try_into()
        .map_err(|_| refuse(Code::SecretEntryKeyStale))?;
    SignedCertificate::from_json_text(certificate_json)
        .and_then(|signed| signed.verify(&root, now))
        .map_err(refuse)
}

/// `null` or `{"approver_keys_sha256":[…],"classes":[…]}`, in any order: sorted here.
fn gates_of(text: &str) -> Result<Option<SignedGates>, Code> {
    gates_of_json(&parse(text.as_bytes(), Code::SecretValueInvalid)?)
}

/// [`gates_of`] of a parsed tree.
pub(crate) fn gates_of_json(tree: &Json) -> Result<Option<SignedGates>, Code> {
    if matches!(tree, Json::Null) {
        return Ok(None);
    }
    let m = members(tree, &["approver_keys_sha256", "classes"]).ok_or(Code::SecretValueInvalid)?;
    let keys = strings(m[0]).ok_or(Code::SecretValueInvalid)?;
    let classes = strings(m[1]).ok_or(Code::SecretValueInvalid)?;
    SignedGates::new(keys, classes).map(Some)
}

/// Checks an entry key's certificate against the root the page ships, at `now_seconds`, and
/// answers the key id.
///
/// # Errors
///
/// `X_SECRET_ENTRY_KEY_STALE` for a certificate that does not read, another root, a bad
/// signature or a date outside its validity.
#[wasm_bindgen]
pub fn verify_entry_certificate(
    certificate_json: &str,
    root_public_key: &[u8],
    now_seconds: u64,
) -> Result<String, JsError> {
    verified(certificate_json, root_public_key, now_seconds).map(|key| key.key_id().to_owned())
}

/// Seals what the person typed as an entry for `org`, `secret` and `version`, to the entry key
/// of a certificate that verifies under `root_public_key` now. wasm-bindgen copies `value` from
/// the page's `Uint8Array` into wasm memory: that copy is wiped here, the page's array is not, so
/// the caller must `fill(0)` its own array once this returns (or throws). `inject` is
/// `{"kind":"bearer"}` and the like; `signed_gates` is `null` or the set;
/// `extension_keys_sha256` is empty when the switch is off. The entry nonce is drawn here.
///
/// # Errors
///
/// `X_SECRET_ENTRY_KEY_STALE` as [`verify_entry_certificate`]; `X_SECRET_VALUE_INVALID` for a
/// field outside its rule (a value under 4 bytes, an extension switch on a `prod` secret).
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)] // One argument per form field, as `write_value`.
pub fn seal_managed_entry(
    certificate_json: &str,
    root_public_key: &[u8],
    now_seconds: u64,
    org: &str,
    secret: &str,
    version: u64,
    value: Vec<u8>,
    hosts: Vec<String>,
    ports: Vec<u16>,
    allow_private: bool,
    database: Option<String>,
    inject: &str,
    tags: Vec<String>,
    signed_gates: &str,
    extension_keys_sha256: Vec<String>,
    entered_by: &str,
    entered_at: u64,
) -> Result<Vec<u8>, JsError> {
    let value = Zeroizing::new(value);
    let entry = verified(certificate_json, root_public_key, now_seconds)?;
    let at = address(org, secret, version)?;
    let plain = ManagedPlain {
        content: ManagedContent::Value(SecretValue::new(value).map_err(refuse)?),
        binding: ItemBinding {
            hosts,
            ports,
            allow_private,
            database,
        },
        inject: plain_read::inject_from_text(inject).map_err(refuse)?,
        tags,
        signed_gates: gates_of(signed_gates).map_err(refuse)?,
        extension_keys_sha256: sorted_set(extension_keys_sha256),
        entry_nonce: new_entry_nonce(&mut OsRandom).map_err(refuse)?,
        entered_by: entered_by.to_owned(),
        entered_at,
    };
    let info = EntryInfo {
        address: ManagedAddress {
            org: at.org,
            secret: at.item,
            version: at.version,
        },
        key_id: entry.key_id().to_owned(),
    };
    seal_entry(&entry, &info, &plain, &mut OsRandom).map_err(refuse)
}
