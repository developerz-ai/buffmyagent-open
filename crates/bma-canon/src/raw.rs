//! JSON as the reader holds it: strings as UTF-16 code units, so a lone surrogate survives the
//! read and is refused at the place the TypeScript serializer refuses it.

use zeroize::Zeroizing;

use crate::fault::Fault;
use crate::jcs::Json;
use crate::path::Path;

/// A string as the reader holds it: UTF-16 code units, wiped when dropped. The reader also
/// parses secret-bearing plaintext, so no copy of a string outlives the tree.
pub(crate) type Units = Zeroizing<Vec<u16>>;

/// A parsed JSON value whose strings are UTF-16 code units. Members are in document order.
pub(crate) enum Raw {
    Null,
    Bool(bool),
    Number(f64),
    String(Units),
    Array(Vec<Raw>),
    Object(Vec<(Units, Raw)>),
}

fn is_lone(units: &[u16]) -> bool {
    char::decode_utf16(units.iter().copied()).any(|char| char.is_err())
}

/// The refusal the serializer reports for the first lone surrogate it meets: members in sorted
/// key order, a key reported at its object's path and a value at its own.
pub(crate) fn first_lone_surrogate(value: &Raw, field: &str) -> Option<Fault> {
    lone_in(value, &Path::Root(field))
}

fn lone_in(value: &Raw, path: &Path<'_>) -> Option<Fault> {
    match value {
        Raw::String(units) => is_lone(units).then(|| path.fault("lone surrogate")),
        Raw::Array(items) => items
            .iter()
            .enumerate()
            .find_map(|(index, item)| lone_in(item, &Path::Index(path, index))),
        Raw::Object(members) => {
            let mut sorted: Vec<&(Units, Raw)> = members.iter().collect();
            sorted.sort_by(|(left, _), (right, _)| left.as_slice().cmp(right.as_slice()));
            sorted.into_iter().find_map(|(key, member)| {
                if is_lone(key) {
                    return Some(path.fault("lone surrogate"));
                }
                lone_in(member, &Path::Units(path, key))
            })
        }
        Raw::Null | Raw::Bool(_) | Raw::Number(_) => None,
    }
}

/// UTF-16 units as a string, lone surrogates as U+FFFD, into a buffer sized once (a unit is at
/// most 3 UTF-8 bytes), so no growth frees a copy unwiped.
pub(crate) fn text_of(units: &[u16]) -> String {
    let mut out = String::with_capacity(units.len() * 3);
    out.extend(
        char::decode_utf16(units.iter().copied())
            .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER)),
    );
    out
}

/// The value with every lone surrogate replaced by U+FFFD. Used only after
/// [`first_lone_surrogate`] answered, or where every string is checked against an ASCII rule.
pub(crate) fn lossy(value: &Raw) -> Json {
    match value {
        Raw::Null => Json::Null,
        Raw::Bool(flag) => Json::Bool(*flag),
        Raw::Number(number) => Json::Number(*number),
        Raw::String(units) => Json::String(text_of(units)),
        Raw::Array(items) => Json::Array(items.iter().map(lossy).collect()),
        Raw::Object(members) => Json::Object(
            members
                .iter()
                .map(|(key, member)| (text_of(key), lossy(member)))
                .collect(),
        ),
    }
}

/// An ECMAScript array index: the canonical decimal spelling of an integer below 2^32 − 1.
fn array_index(key: &str) -> Option<u32> {
    let canonical = key == "0" || (!key.starts_with('0') && !key.is_empty());
    let index: u32 = key.parse().ok().filter(|_| canonical)?;
    (index < u32::MAX && key.bytes().all(|byte| byte.is_ascii_digit())).then_some(index)
}

/// Members in the order ECMAScript's `Object.keys` lists them: array indexes ascending, then the
/// other keys in insertion order. Refusals that walk an object name the first fault in this order.
pub(crate) fn js_key_order(members: &[(String, Json)]) -> Vec<&(String, Json)> {
    let mut ordered: Vec<&(String, Json)> = members.iter().collect();
    ordered.sort_by_key(|(key, _)| match array_index(key) {
        Some(index) => (0, index),
        None => (1, 0),
    });
    ordered
}
