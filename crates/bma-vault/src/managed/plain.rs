//! `ManagedPlain`: what an entry and an envelope hold, the JCS of one of two shapes.
//!
//! One value (slice 25):
//!
//! ```text
//! { "binding": {…}, "entered_at": 1893456000, "entered_by": "<user uuid>",
//!   "entry_nonce": "<22+ base64url>", "extension_keys_sha256": ["<hex>"], "inject": {…},
//!   "signed_gates": null | {…}, "tags": ["prod"], "value": "<base64url>" }
//! ```
//!
//! A sealed credential form (slice 27): `fields`, `form`, `inject` as a rule list and `request`
//! in place of `value` and the single `inject` ([`super::fields`], [`super::inject_rules`]).
//!
//! ```text
//! { "binding": {…}, "entered_at": …, "entered_by": …, "entry_nonce": …,
//!   "extension_keys_sha256": […], "fields": { "<name>": "<base64url>" },
//!   "form": [ { "label": …, "name": …, "type": … } ], "inject": [ rule ],
//!   "request": null | "<id>", "signed_gates": null | {…}, "tags": […] }
//! ```
//!
//! A text is one shape or the other by its member set (`plain_codec`). A single value sealed
//! before slice 27 reads as it always did.

use std::fmt;

use bma_canon::Json;
use bma_types::Code;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::fields::{self, SealedFields};
use super::gates::SignedGates;
use super::json::{canonical, is_sha256_hex, is_sorted_set, parse};
use super::names::segment;
use crate::format::MAX_INTEGER;
use crate::plain::{Content, Injection, ItemBinding, ItemPlain, SecretValue};
use crate::random::{Random, array};
use crate::{b64, plain_json, plain_rules};

pub(crate) use super::plain_codec::{decode, encode};

/// The fewest characters of an entry nonce: 16 bytes in base64url.
pub const MIN_NONCE_LEN: usize = 22;
/// What the item codec is given in place of the value: it fits every injection.
pub(super) const STAND_IN: &[u8] = b"user:pass";
/// The most extension keys.
pub const MAX_EXTENSION_KEYS: usize = 16;
/// Tags whose secrets can never be released to a browser extension (step 17): the one list both
/// the seal and the release read. `production` is the tag the built-in deploy gate keys on
/// (`bma-approval`), so it is guarded beside `prod`.
pub const NO_RELEASE_TAGS: [&str; 4] = ["prod", "production", "payments", "deploy"];

/// What is sealed.
pub enum ManagedContent {
    /// One secret value, `value` in JCS, attached by [`ManagedPlain::inject`].
    Value(SecretValue),
    /// The sealed fields of a credential form, with the rules that place them. The plaintext's
    /// `inject` is then [`Injection::Rules`].
    Fields(SealedFields),
}

/// The plaintext of an entry and of an envelope. Holds a secret: zeroized on drop, no `Clone`,
/// and `Debug` leaves the value out.
pub struct ManagedPlain {
    /// The value, or the fields.
    pub content: ManagedContent,
    /// Where it may go. The executor enforces this copy, not the AAD's.
    pub binding: ItemBinding,
    /// How a single value is attached; [`Injection::Rules`] for a sealed form, whose rules are
    /// in its content.
    pub inject: Injection,
    /// `prod`, `production`, `payments`, `deploy` and free tags.
    pub tags: Vec<String>,
    /// The gates the app cannot lower, or `None`.
    pub signed_gates: Option<SignedGates>,
    /// SHA-256 of each browser extension device key the value may be released to, lowercase hex,
    /// sorted. Empty: the switch is off.
    pub extension_keys_sha256: Vec<String>,
    /// Single use: `consumed/<org>/<nonce>`.
    pub entry_nonce: String,
    /// The person who typed it, a lowercase UUID.
    pub entered_by: String,
    /// When, in Unix seconds.
    pub entered_at: u64,
}

impl fmt::Debug for ManagedPlain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedPlain")
            .field("fields", &field_names(self))
            .field("binding", &self.binding)
            .field("inject", &self.inject)
            .field("tags", &self.tags)
            .field("signed_gates", &self.signed_gates)
            .field("extension_keys_sha256", &self.extension_keys_sha256)
            .field("entered_at", &self.entered_at)
            .finish_non_exhaustive()
    }
}

impl ManagedPlain {
    /// The private vault's plaintext, for the resolver: `created_by` and `created_at` are
    /// `entered_by` and `entered_at`. The value moves; nothing is copied.
    #[must_use]
    pub fn into_item_plain(self) -> ItemPlain {
        let content = match self.content {
            ManagedContent::Value(value) => Content::Value(value),
            ManagedContent::Fields(fields) => Content::Fields(fields),
        };
        ItemPlain {
            content,
            binding: self.binding,
            inject: self.inject,
            tags: self.tags,
            created_by: self.entered_by,
            created_at: self.entered_at,
        }
    }

    /// The setup request a sealed form answers; `None` for a single value and for a form
    /// entered without one.
    #[must_use]
    pub fn request(&self) -> Option<&str> {
        match &self.content {
            ManagedContent::Value(_) => None,
            ManagedContent::Fields(fields) => fields.request.as_deref(),
        }
    }
}

/// A new entry nonce: 16 random bytes in base64url.
///
/// # Errors
///
/// As [`Random::fill`].
pub fn new_entry_nonce(random: &mut dyn Random) -> Result<String, Code> {
    let bytes: [u8; 16] = array(random)?;
    Ok(b64::encode(&bytes).to_string())
}

/// The sealed field names, sorted: `["value"]` for one value.
#[must_use]
pub fn field_names(plain: &ManagedPlain) -> Vec<String> {
    match &plain.content {
        ManagedContent::Value(_) => vec!["value".to_owned()],
        ManagedContent::Fields(fields) => fields.names(),
    }
}

/// SHA-256 of the JCS of `inject`, as sealed: the one injection of a value, the rule list of a
/// form.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` when the item rules refuse a field.
pub fn inject_sha256(plain: &ManagedPlain) -> Result<[u8; 32], Code> {
    if let ManagedContent::Fields(fields) = &plain.content {
        return fields.rules.sha256();
    }
    let parts = item_parts(plain)?;
    let inject = member(&parts, "inject").ok_or(Code::SecretValueInvalid)?;
    Ok(Sha256::digest(canonical(inject, Code::SecretValueInvalid)?).into())
}

pub(crate) fn member<'a>(json: &'a Json, name: &str) -> Option<&'a Json> {
    let Json::Object(found) = json else {
        return None;
    };
    found.iter().find(|(key, _)| key == name).map(|(_, v)| v)
}

/// The item codec's tree of the shared parts, beside a stand-in value (and, for a form, a
/// stand-in injection): checks every item rule.
pub(crate) fn item_parts(plain: &ManagedPlain) -> Result<Json, Code> {
    let inject = match plain.content {
        ManagedContent::Value(_) => plain.inject.clone(),
        ManagedContent::Fields(_) => Injection::Bearer,
    };
    let stand_in = ItemPlain {
        content: Content::Value(SecretValue::new(Zeroizing::new(STAND_IN.to_vec()))?),
        binding: plain.binding.clone(),
        inject,
        tags: plain.tags.clone(),
        created_by: plain.entered_by.clone(),
        created_at: plain.entered_at,
    };
    parse(&plain_json::encode(&stand_in)?, Code::SecretValueInvalid)
}

/// The rules the managed vault adds to the item's.
pub(crate) fn check(plain: &ManagedPlain) -> Result<(), Code> {
    let keys = &plain.extension_keys_sha256;
    let guarded = plain
        .tags
        .iter()
        .any(|tag| NO_RELEASE_TAGS.contains(&tag.as_str()));
    // A form's injection is its rule list, and only a form's.
    let content = match &plain.content {
        ManagedContent::Value(value) => {
            plain.inject != Injection::Rules && plain_rules::value(&plain.inject, value)
        }
        ManagedContent::Fields(sealed) => {
            plain.inject == Injection::Rules && fields::check(sealed).is_ok()
        }
    };
    let ok = content
        && segment(&plain.entry_nonce).is_ok()
        && plain.entry_nonce.len() >= MIN_NONCE_LEN
        && keys.len() <= MAX_EXTENSION_KEYS
        && is_sorted_set(keys)
        && keys.iter().all(|key| is_sha256_hex(key))
        && !(guarded && !keys.is_empty())
        // A value that may be released to an extension has no gate the app cannot lower: the
        // app would ask for the release instead of the gated call.
        && !(plain.signed_gates.is_some() && !keys.is_empty())
        && plain.entered_at <= MAX_INTEGER;
    ok.then_some(()).ok_or(Code::SecretValueInvalid)
}
