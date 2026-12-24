//! Browser binding of a sealed credential form's entry (104/27), wasm32 only. The page hands
//! each sealed field's value in once ([`FormEntry::add`]), then seals them with everything that
//! is not secret ([`FormEntry::seal`]). Nothing reads a value back: [`FormEntry`] has no getter,
//! and the one output is the sealed entry.
//!
//! The same rules run here as in the sidecar (`managed::form_check`): a form field of a secret
//! type, or with a secret word in its name or label, that was not added as a sealed field
//! refuses the seal. So a page that forgets the forced-secret rule fails here, before anything
//! leaves the browser. [`check_form`] asks the same of a form nobody has answered yet.

use bma_canon::Json;
use bma_types::Code;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::hpke::KeyPair;
use crate::managed::json::{members, number, parse, sorted_set, string, strings};
use crate::managed::plain::new_entry_nonce;
use crate::managed::{
    AskedField, EntryInfo, EntryLink, FieldType, FormField, InjectRules, ManagedAddress,
    ManagedContent, ManagedPlain, SealedFields, form_check, seal_linked_entry,
};
use crate::plain::{Injection, ItemBinding, SecretValue};
use crate::random::OsRandom;
use crate::wasm::{address, refuse};
use crate::wasm_managed::{gates_of_json, verified};

/// The members of the `spec` JSON of [`FormEntry::seal`].
const SPEC: [&str; 16] = [
    "org",
    "secret",
    "version",
    "request",
    "link",
    "form",
    "inject",
    "hosts",
    "ports",
    "allow_private",
    "database",
    "tags",
    "signed_gates",
    "extension_keys_sha256",
    "entered_by",
    "entered_at",
];

/// The sealed values of one form, held in WebAssembly memory until they are sealed.
#[wasm_bindgen]
#[derive(Default)]
pub struct FormEntry {
    values: Vec<(String, SecretValue)>,
}

fn optional(json: &Json) -> Result<Option<String>, Code> {
    match json {
        Json::Null => Ok(None),
        other => string(other).map(Some).ok_or(Code::SecretValueInvalid),
    }
}

fn form_of(json: &Json) -> Option<Vec<FormField>> {
    let Json::Array(listed) = json else {
        return None;
    };
    let field = |json: &Json| {
        let m = members(json, &["name", "label", "type"])?;
        let kind = FieldType::parse(&string(m[2])?)?;
        Some(FormField {
            name: string(m[0])?,
            label: string(m[1])?,
            kind,
        })
    };
    listed.iter().map(field).collect()
}

/// Why the form `form` is refused, in words for whoever wrote it, or `undefined` for a form a
/// person can answer. Call it when a form is made, and before a page asks for a value. `form` is
/// a JSON array of `{ "name", "label", "type", "visibility" }`, each with exactly these members;
/// `visibility` is `agent`, `person` or `secret`.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a text that is not such an array.
#[wasm_bindgen(js_name = checkForm)]
pub fn check_form(form: &str) -> Result<Option<String>, JsError> {
    let bad = Code::SecretValueInvalid;
    let tree = parse(form.as_bytes(), bad).map_err(refuse)?;
    let asked = asked_of(&tree).ok_or_else(|| refuse(bad))?;
    Ok(form_check::check_form(&asked)
        .err()
        .map(|fault| fault.to_string()))
}

fn asked_of(json: &Json) -> Option<Vec<AskedField>> {
    let Json::Array(listed) = json else {
        return None;
    };
    let asked = |json: &Json| {
        let m = members(json, &["name", "label", "type", "visibility"])?;
        let visibility = string(m[3])?;
        let known = ["agent", "person", "secret"].contains(&visibility.as_str());
        known.then_some(AskedField {
            field: FormField {
                name: string(m[0])?,
                label: string(m[1])?,
                kind: FieldType::parse(&string(m[2])?)?,
            },
            secret: visibility == "secret",
        })
    };
    listed.iter().map(asked).collect()
}

#[wasm_bindgen]
impl FormEntry {
    /// An entry with no value yet.
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new() -> FormEntry {
        Self::default()
    }

    /// Takes the value of one sealed field. wasm-bindgen copies `value` from the page's
    /// `Uint8Array` into wasm memory: that copy is wiped when the entry is sealed or dropped,
    /// the page's array is not, so the caller must `fill(0)` its own array once this returns.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for a value under 4 bytes or over 64 KiB, or a name added
    /// before.
    pub fn add(&mut self, name: &str, value: Vec<u8>) -> Result<(), JsError> {
        let value = SecretValue::new(Zeroizing::new(value)).map_err(refuse)?;
        if self.values.iter().any(|(known, _)| known == name) {
            return Err(refuse(Code::SecretValueInvalid));
        }
        self.values.push((name.to_owned(), value));
        Ok(())
    }

    /// Seals the values added so far as an entry, to the entry key of a certificate that
    /// verifies under `root_public_key` at `now_seconds`. `spec` is one JSON object with exactly
    /// these members, none of them secret:
    ///
    /// ```text
    /// { "org": "<uuid>", "secret": "<uuid>", "version": 1,
    ///   "request": null | "<setup request id>", "link": null | "<link id>",
    ///   "form": [ { "name": "api_key", "label": "API key", "type": "token" }, … ],
    ///   "inject": [ rule, … ],
    ///   "hosts": ["api.example.com"], "ports": [443], "allow_private": false,
    ///   "database": null | "app", "tags": [], "signed_gates": null | {…},
    ///   "extension_keys_sha256": [], "entered_by": "<user uuid>", "entered_at": 1893456000 }
    /// ```
    ///
    /// `form` lists every field of the form that holds a value, sealed or not. The entry nonce
    /// is drawn here. The entry is consumed: its values are wiped whether it seals or not.
    ///
    /// # Errors
    ///
    /// `X_SECRET_ENTRY_KEY_STALE` for a certificate that does not verify;
    /// `X_SECRET_VALUE_INVALID` for a `spec` that does not read, or a rule of the form broken (a
    /// field that must be sealed and was not added, a sealed field the form does not list, a
    /// line break in a field that is not `multiline_secret` or `key_file`).
    pub fn seal(
        self,
        certificate_json: &str,
        root_public_key: &[u8],
        now_seconds: u64,
        spec: &str,
    ) -> Result<Vec<u8>, JsError> {
        let entry = verified(certificate_json, root_public_key, now_seconds)?;
        let bad = Code::SecretValueInvalid;
        let tree = parse(spec.as_bytes(), bad).map_err(refuse)?;
        let m = members(&tree, &SPEC).ok_or_else(|| refuse(bad))?;
        let text = |json: &Json| string(json).ok_or_else(|| refuse(bad));
        let list = |json: &Json| strings(json).ok_or_else(|| refuse(bad));
        let version = number(m[2], u64::MAX).ok_or_else(|| refuse(bad))?;
        let at = address(&text(m[0])?, &text(m[1])?, version)?;
        let (request, link) = (
            optional(m[3]).map_err(refuse)?,
            optional(m[4]).map_err(refuse)?,
        );
        let rules = InjectRules::from_json(m[6]).ok_or_else(|| refuse(bad))?;
        let form = form_of(m[5]).ok_or_else(|| refuse(bad))?;
        let fields =
            SealedFields::new(self.values, form, rules, request.clone()).map_err(refuse)?;
        let ports = match m[8] {
            Json::Array(items) => items
                .iter()
                .map(|port| number(port, u64::from(u16::MAX)).and_then(|p| u16::try_from(p).ok()))
                .collect::<Option<Vec<u16>>>()
                .ok_or_else(|| refuse(bad))?,
            _ => return Err(refuse(bad)),
        };
        let plain = ManagedPlain {
            content: ManagedContent::Fields(fields),
            binding: ItemBinding {
                hosts: list(m[7])?,
                ports,
                allow_private: matches!(m[9], Json::Bool(true)),
                database: optional(m[10]).map_err(refuse)?,
            },
            inject: Injection::Rules,
            tags: list(m[11])?,
            signed_gates: gates_of_json(m[12]).map_err(refuse)?,
            extension_keys_sha256: sorted_set(list(m[13])?),
            entry_nonce: new_entry_nonce(&mut OsRandom).map_err(refuse)?,
            entered_by: text(m[14])?,
            entered_at: number(m[15], u64::MAX).ok_or_else(|| refuse(bad))?,
        };
        if !matches!(m[9], Json::Bool(_)) {
            return Err(refuse(bad));
        }
        let info = EntryInfo {
            address: ManagedAddress {
                org: at.org,
                secret: at.item,
                version: at.version,
            },
            key_id: entry.key_id().to_owned(),
        };
        // A request is answered through its link: one without is a page built wrong.
        let from = match (link, request) {
            (Some(link), request) => Some(EntryLink { link, request }),
            (None, None) => None,
            (None, Some(_)) => return Err(refuse(bad)),
        };
        let ephemeral = KeyPair::generate(&mut OsRandom).map_err(refuse)?;
        seal_linked_entry(&entry, (&info, from.as_ref()), &plain, &ephemeral).map_err(refuse)
    }
}
