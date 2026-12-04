//! `ManagedPlain`: what an entry and an envelope hold, the JCS of
//!
//! ```text
//! { "binding": {…}, "entered_at": 1893456000, "entered_by": "<user uuid>",
//!   "entry_nonce": "<22+ base64url>", "extension_keys_sha256": ["<hex>"], "inject": {…},
//!   "signed_gates": null | {…}, "tags": ["prod"], "value": "<base64url>" }
//! ```
//!
//! `binding`, `inject` and `tags` are written and read by the private vault's item codec (one
//! spelling, one set of rules for both vaults): the codec sees them beside a stand-in value, and
//! the real value never passes through it. Slice 27 adds `fields` beside `value` as another
//! [`ManagedContent`].

use std::fmt;

use bma_canon::{Json, canonicalize_into};
use bma_types::Code;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::gates::SignedGates;
use super::json::{
    canonical, integer, is_sha256_hex, is_sorted_set, members, number, object, parse, string,
    strings, text, texts,
};
use super::names::segment;
use crate::format::MAX_INTEGER;
use crate::plain::{Content, Injection, ItemBinding, ItemPlain, SecretValue};
use crate::plain_json::scrub;
use crate::random::{Random, array};
use crate::{b64, plain_json, plain_read};

/// Room for the largest plaintext, so the text never grows and leaves a copy in freed memory.
const PLAIN_CAPACITY: usize = 192 * 1024;
/// The fewest characters of an entry nonce: 16 bytes in base64url.
pub const MIN_NONCE_LEN: usize = 22;
/// The most extension keys.
pub const MAX_EXTENSION_KEYS: usize = 16;
/// Tags whose secrets can never be released to a browser extension (step 17): the one list both
/// the seal and the release read. `production` is the tag the built-in deploy gate keys on
/// (`bma-approval`), so it is guarded beside `prod`.
pub const NO_RELEASE_TAGS: [&str; 4] = ["prod", "production", "payments", "deploy"];
/// The item codec's stand-in for the value: four zero bytes.
const STAND_IN: &str = "AAAAAA";
const MEMBERS: [&str; 9] = [
    "binding",
    "entered_at",
    "entered_by",
    "entry_nonce",
    "extension_keys_sha256",
    "inject",
    "signed_gates",
    "tags",
    "value",
];

/// What is sealed. One value now; slice 27 adds named fields.
pub enum ManagedContent {
    /// One secret value, `value` in JCS.
    Value(SecretValue),
}

/// The plaintext of an entry and of an envelope. Holds a secret: zeroized on drop, no `Clone`,
/// and `Debug` leaves the value out.
pub struct ManagedPlain {
    /// The value.
    pub content: ManagedContent,
    /// Where it may go. The executor enforces this copy, not the AAD's.
    pub binding: ItemBinding,
    /// How it is attached.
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
        let ManagedContent::Value(value) = self.content;
        ItemPlain {
            content: Content::Value(value),
            binding: self.binding,
            inject: self.inject,
            tags: self.tags,
            created_by: self.entered_by,
            created_at: self.entered_at,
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
    match plain.content {
        ManagedContent::Value(_) => vec!["value".to_owned()],
    }
}

/// SHA-256 of the JCS of `inject`, as sealed.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` when the item rules refuse a field.
pub fn inject_sha256(plain: &ManagedPlain) -> Result<[u8; 32], Code> {
    let parts = item_parts(plain)?;
    let inject = member(&parts, "inject").ok_or(Code::SecretValueInvalid)?;
    Ok(Sha256::digest(canonical(inject, Code::SecretValueInvalid)?).into())
}

fn member<'a>(json: &'a Json, name: &str) -> Option<&'a Json> {
    let Json::Object(found) = json else {
        return None;
    };
    found.iter().find(|(key, _)| key == name).map(|(_, v)| v)
}

/// The item codec's tree of the shared parts, beside a stand-in value: checks every item rule.
fn item_parts(plain: &ManagedPlain) -> Result<Json, Code> {
    let stand_in = ItemPlain {
        content: Content::Value(SecretValue::new(Zeroizing::new(vec![0; 4]))?),
        binding: plain.binding.clone(),
        inject: plain.inject.clone(),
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
    let ok = segment(&plain.entry_nonce).is_ok()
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

/// The JCS bytes, after checking every rule.
pub(crate) fn encode(plain: &ManagedPlain) -> Result<Zeroizing<Vec<u8>>, Code> {
    check(plain)?;
    let parts = item_parts(plain)?;
    let part = |name| {
        member(&parts, name)
            .cloned()
            .ok_or(Code::SecretValueInvalid)
    };
    let ManagedContent::Value(value) = &plain.content;
    let mut tree = object(vec![
        ("binding", part("binding")?),
        ("entered_at", integer(plain.entered_at)),
        ("entered_by", text(&plain.entered_by)),
        ("entry_nonce", text(&plain.entry_nonce)),
        ("extension_keys_sha256", texts(&plain.extension_keys_sha256)),
        ("inject", part("inject")?),
        (
            "signed_gates",
            SignedGates::to_json(plain.signed_gates.as_ref()),
        ),
        ("tags", part("tags")?),
        (
            "value",
            Json::String(std::mem::take(&mut *b64::encode(value.expose()))),
        ),
    ]);
    let mut out = Zeroizing::new(String::with_capacity(PLAIN_CAPACITY));
    let written = canonicalize_into(&tree, "managed", &mut out);
    scrub(&mut tree);
    written.map_err(|_| Code::SecretValueInvalid)?;
    Ok(Zeroizing::new(std::mem::take(&mut *out).into_bytes()))
}

/// The plaintext of JCS bytes, in its one spelling only.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a value under 4 bytes (or over 64 KiB) or a managed rule broken
/// (an extension switch on a `prod` secret or beside signed gates); `X_SECRET_FORMAT_UNSUPPORTED`
/// for anything else.
pub(crate) fn decode(bytes: &[u8]) -> Result<ManagedPlain, Code> {
    let mut tree = parse(bytes, Code::SecretFormatUnsupported)?;
    let plain = read(&tree);
    scrub(&mut tree);
    let plain = plain?;
    check(&plain)?;
    let again = encode(&plain).map_err(|_| Code::SecretFormatUnsupported)?;
    (again[..] == *bytes)
        .then_some(plain)
        .ok_or(Code::SecretFormatUnsupported)
}

fn read(tree: &Json) -> Result<ManagedPlain, Code> {
    let refused = Code::SecretFormatUnsupported;
    let m = members(tree, &MEMBERS).ok_or(refused)?;
    let value = match m[8] {
        Json::String(encoded) => b64::decode(encoded).ok_or(refused)?,
        _ => return Err(refused),
    };
    let value = SecretValue::new(value)?;
    let mut stand_in = object(vec![
        ("binding", m[0].clone()),
        ("created_at", m[1].clone()),
        ("created_by", m[2].clone()),
        ("inject", m[5].clone()),
        ("kind", text("value")),
        ("tags", m[7].clone()),
        ("value", text(STAND_IN)),
    ]);
    let item = canonical(&stand_in, refused).and_then(|text| plain_read::decode(&text));
    scrub(&mut stand_in);
    let item = item?;
    Ok(ManagedPlain {
        content: ManagedContent::Value(value),
        binding: item.binding,
        inject: item.inject,
        tags: item.tags,
        signed_gates: SignedGates::from_json(m[6]).ok_or(refused)?,
        extension_keys_sha256: strings(m[4]).ok_or(refused)?,
        entry_nonce: string(m[3]).ok_or(refused)?,
        entered_by: item.created_by,
        entered_at: number(m[1], MAX_INTEGER).ok_or(refused)?,
    })
}
