//! `form`, the one member of a canonical request that may be absent: what a call through a sealed
//! credential form adds. The rules of the form are sealed in one version of one item, and they
//! write plain values of the connection into the call after the request is built, so nothing else
//! in the request shows either. An approver reads both here, as text and not behind a digest.

use std::collections::BTreeMap;

use crate::jcs::Json;
use crate::rules::{is_exp, is_uuid};

/// The key of the member.
pub(crate) const FORM: &str = "form";
/// The most fields of one form.
pub const MAX_FIELDS: usize = 20;
/// The longest field name, in bytes.
pub const MAX_FIELD_NAME: usize = 32;
/// The longest plain value, in bytes of UTF-8.
pub const MAX_FIELD_VALUE: usize = 4096;

/// What a call through a sealed form adds to its canonical request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FormCall {
    /// Lowercase UUID of the sealed item the rules are read from.
    pub item: String,
    /// The item's version, from 1: another version may hold other rules and other sealed fields.
    pub version: u64,
    /// The plain values of the connection the call uses, by name: what a rule reads, and what
    /// the agent's `{{name}}` placeholders were filled with.
    pub fields: BTreeMap<String, String>,
}

/// A form field's name: `[a-z][a-z0-9_]{0,31}`.
#[must_use]
pub fn is_field_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && name.len() <= MAX_FIELD_NAME
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A plain value: at most [`MAX_FIELD_VALUE`] bytes and no control character (Unicode `Cc`). A
/// control character ends or splits a value where it lands (a database login, a header), and
/// shows an approver something other than what is sent.
#[must_use]
pub fn is_field_value(value: &str) -> bool {
    value.len() <= MAX_FIELD_VALUE && !value.chars().any(char::is_control)
}

/// The members of a `form` object in the order `fields`, `item`, `version`, and no other.
fn parts(form: &Json) -> Option<[&Json; 3]> {
    let Json::Object(members) = form else {
        return None;
    };
    let get = |key: &str| {
        members
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    };
    let found = [get("fields")?, get("item")?, get("version")?];
    (members.len() == found.len()).then_some(found)
}

/// The phrase `form` breaks, or `None`.
pub(crate) fn form_rule(form: &Json) -> Option<&'static str> {
    let Some([fields, item, version]) = parts(form) else {
        return Some("not an object of fields, item and version");
    };
    if !matches!(item, Json::String(text) if is_uuid(text)) {
        return Some("the item is not a lowercase UUID");
    }
    if !is_exp(version) {
        return Some("the version is not an integer above 0");
    }
    let Json::Object(members) = fields else {
        return Some("fields is not an object");
    };
    if members.len() > MAX_FIELDS {
        return Some("more than 20 fields");
    }
    members.iter().find_map(|(name, value)| match value {
        _ if !is_field_name(name) => Some("a field name is not [a-z][a-z0-9_]{0,31}"),
        Json::String(text) if is_field_value(text) => None,
        _ => Some("a field value is not text of at most 4096 bytes with no control character"),
    })
}

impl FormCall {
    pub(crate) fn to_json(&self) -> Json {
        let text = |value: &str| Json::String(value.to_owned());
        let fields = self.fields.iter();
        let fields = fields.map(|(name, value)| (name.clone(), text(value)));
        // A version above 2^53 is refused before it could lose precision here (`validate`).
        #[allow(clippy::cast_precision_loss)]
        let version = self.version as f64;
        Json::Object(vec![
            ("fields".to_owned(), Json::Object(fields.collect())),
            ("item".to_owned(), text(&self.item)),
            ("version".to_owned(), Json::Number(version)),
        ])
    }

    /// Reads a member that passed [`form_rule`].
    pub(crate) fn from_json(form: &Json) -> Option<Self> {
        let [
            Json::Object(fields),
            Json::String(item),
            Json::Number(version),
        ] = parts(form)?
        else {
            return None;
        };
        let field = |(name, value): &(String, Json)| match value {
            Json::String(text) => Some((name.clone(), text.clone())),
            _ => None,
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let version = *version as u64;
        Some(Self {
            item: item.clone(),
            version,
            fields: fields.iter().map(field).collect::<Option<_>>()?,
        })
    }
}
