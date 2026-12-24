//! `fields`, the one member of a canonical request that may be absent: the plain values of the
//! connection a call uses, by name. An approver reads them in the request itself, not behind a
//! digest, because nothing else in it shows them: a rule of a sealed credential form writes them
//! into the call after the request is built.

use std::collections::BTreeMap;

use crate::jcs::Json;

/// The key of the member.
pub(crate) const FIELDS: &str = "fields";
/// The most fields of one form, so the most `fields` names.
pub const MAX_FIELDS: usize = 20;
/// The longest field name, in bytes.
pub const MAX_FIELD_NAME: usize = 32;
/// The longest value, in bytes of UTF-8.
pub const MAX_FIELD_VALUE: usize = 4096;

/// A form field's name: `[a-z][a-z0-9_]{0,31}`.
#[must_use]
pub fn is_field_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && name.len() <= MAX_FIELD_NAME
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The phrase `value` breaks as the `fields` member, or `None`. A call that uses no plain value
/// has no member: an empty object would be a second spelling of the same request.
pub(crate) fn fields_rule(value: &Json) -> Option<&'static str> {
    let Json::Object(members) = value else {
        return Some("not an object");
    };
    if !(1..=MAX_FIELDS).contains(&members.len()) {
        return Some("not 1 to 20 fields");
    }
    members.iter().find_map(|(name, value)| match value {
        _ if !is_field_name(name) => Some("a field name is not [a-z][a-z0-9_]{0,31}"),
        Json::String(text) if text.len() <= MAX_FIELD_VALUE => None,
        _ => Some("a field value is not text of at most 4096 bytes"),
    })
}

/// The member of a request that uses `fields`, or `None` when it uses none.
pub(crate) fn to_member(fields: &BTreeMap<String, String>) -> Option<(String, Json)> {
    let members = |(name, value): (&String, &String)| (name.clone(), Json::String(value.clone()));
    (!fields.is_empty()).then(|| {
        let object = Json::Object(fields.iter().map(members).collect());
        (FIELDS.to_owned(), object)
    })
}

/// The fields of a member that passed [`fields_rule`].
pub(crate) fn from_member(member: Option<&Json>) -> Option<BTreeMap<String, String>> {
    match member {
        None => Some(BTreeMap::new()),
        Some(Json::Object(members)) => members
            .iter()
            .map(|(name, value)| match value {
                Json::String(text) => Some((name.clone(), text.clone())),
                _ => None,
            })
            .collect(),
        Some(_) => None,
    }
}
