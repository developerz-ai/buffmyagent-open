//! The JCS text of a [`ManagedPlain`], in its two shapes. A plaintext holds exactly one of
//! `value` (one secret and its injection, the shape of slice 25) or `fields` (a sealed form:
//! `fields`, `form`, the `inject` rule list and `request`, slice 27). The member set says which:
//! a text with both, or with neither, is not read.
//!
//! `binding` and `tags` are written and read by the private vault's item codec beside a stand-in
//! value (one spelling, one set of rules for both vaults); a single value's `inject` too.

use bma_canon::{Json, canonicalize_into};
use bma_types::Code;
use zeroize::Zeroizing;

use super::fields::SealedFields;
use super::gates::SignedGates;
use super::json::{
    canonical, integer, members, number, object, parse, string, strings, text, texts,
};
use super::plain::{ManagedContent, ManagedPlain, check, item_parts, member};
use crate::format::MAX_INTEGER;
use crate::plain::{Injection, SecretValue};
use crate::plain_json::scrub;
use crate::{b64, plain_read};

/// Room for the largest plaintext, so the text never grows and leaves a copy in freed memory.
const PLAIN_CAPACITY: usize = 192 * 1024;
/// The item codec's stand-in for the value: four zero bytes.
const STAND_IN: &str = "AAAAAA";
const SHARED: [&str; 7] = [
    "binding",
    "entered_at",
    "entered_by",
    "entry_nonce",
    "extension_keys_sha256",
    "signed_gates",
    "tags",
];
const VALUE_ONLY: [&str; 2] = ["inject", "value"];
const FIELDS_ONLY: [&str; 4] = ["fields", "form", "inject", "request"];

/// The JCS bytes, after checking every rule.
pub(crate) fn encode(plain: &ManagedPlain) -> Result<Zeroizing<Vec<u8>>, Code> {
    check(plain)?;
    let parts = item_parts(plain)?;
    let part = |name| {
        member(&parts, name)
            .cloned()
            .ok_or(Code::SecretValueInvalid)
    };
    let mut all = vec![
        ("binding", part("binding")?),
        ("entered_at", integer(plain.entered_at)),
        ("entered_by", text(&plain.entered_by)),
        ("entry_nonce", text(&plain.entry_nonce)),
        ("extension_keys_sha256", texts(&plain.extension_keys_sha256)),
        (
            "signed_gates",
            SignedGates::to_json(plain.signed_gates.as_ref()),
        ),
        ("tags", part("tags")?),
    ];
    match &plain.content {
        ManagedContent::Value(value) => {
            let encoded = std::mem::take(&mut *b64::encode(value.expose()));
            all.extend([
                ("inject", part("inject")?),
                ("value", Json::String(encoded)),
            ]);
        }
        ManagedContent::Fields(fields) => {
            let (sealed, form) = fields.to_json();
            let request = fields.request.as_deref().map_or(Json::Null, text);
            all.extend([
                ("fields", sealed),
                ("form", form),
                ("inject", fields.rules.to_json()),
                ("request", request),
            ]);
        }
    }
    let mut tree = object(all);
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
/// `X_SECRET_VALUE_INVALID` for a value under 4 bytes (or over 64 KiB) or a rule broken (an
/// extension switch on a `prod` secret or beside signed gates, a form field that must be sealed
/// and is not); `X_SECRET_FORMAT_UNSUPPORTED` for anything else.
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

/// The members of `tree` named by `SHARED` and then `own`, when it has exactly those.
fn shape<'a>(tree: &'a Json, own: &[&str]) -> Option<Vec<&'a Json>> {
    let names: Vec<&str> = SHARED.iter().chain(own).copied().collect();
    members(tree, &names)
}

fn read(tree: &Json) -> Result<ManagedPlain, Code> {
    let refused = Code::SecretFormatUnsupported;
    let (m, content, inject) = if let Some(m) = shape(tree, &VALUE_ONLY) {
        let value = match m[8] {
            Json::String(encoded) => b64::decode(encoded).ok_or(refused)?,
            _ => return Err(refused),
        };
        let content = ManagedContent::Value(SecretValue::new(value)?);
        let inject = m[7].clone();
        (m, content, Some(inject))
    } else if let Some(m) = shape(tree, &FIELDS_ONLY) {
        let fields = SealedFields::read(m[7], m[8], m[9], m[10])?;
        (m, ManagedContent::Fields(fields), None)
    } else {
        return Err(refused);
    };
    let fields_shape = inject.is_none();
    let mut stand_in = object(vec![
        ("binding", m[0].clone()),
        ("created_at", m[1].clone()),
        ("created_by", m[2].clone()),
        (
            "inject",
            inject.unwrap_or_else(|| object(vec![("kind", text("bearer"))])),
        ),
        ("kind", text("value")),
        ("tags", m[6].clone()),
        ("value", text(STAND_IN)),
    ]);
    let item = canonical(&stand_in, refused).and_then(|text| plain_read::decode(&text));
    scrub(&mut stand_in);
    let item = item?;
    Ok(ManagedPlain {
        content,
        binding: item.binding,
        inject: if fields_shape {
            Injection::Rules
        } else {
            item.inject
        },
        tags: item.tags,
        signed_gates: SignedGates::from_json(m[5]).ok_or(refused)?,
        extension_keys_sha256: strings(m[4]).ok_or(refused)?,
        entry_nonce: string(m[3]).ok_or(refused)?,
        entered_by: item.created_by,
        entered_at: number(m[1], MAX_INTEGER).ok_or(refused)?,
    })
}
