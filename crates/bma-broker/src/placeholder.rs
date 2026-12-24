//! Placeholders the agent writes, and keys pasted where they do not belong (plan 104, slice 27,
//! "Inject rules" points 2 and 7).
//!
//! An agent may write `{{name}}` in its call. [`fill_agent_placeholders`] replaces the name of an
//! `agent` field anywhere. The name of a sealed field (or of a TOTP variable) is accepted only at
//! the exact position an inject rule fills, where the rule overwrites it; anywhere else
//! [`check_placeholders`] refuses the call with [`Code::SecretReferenceInvalid`] and the allowed
//! positions. A name that is neither is not ours and is left alone. Nothing here logs, and no
//! refusal carries the agent's text.
//!
//! [`looks_like_known_key`] finds a documented provider key format in text the agent sent.

mod known_keys;
mod scan;

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use bma_types::Code;
use serde::de::IgnoredAny;
use zeroize::Zeroizing;

pub use known_keys::{KnownKey, looks_like_known_key};

use crate::error::Refusal;
use crate::forms::percent_encode;
use crate::inject_plan::{Fields, InjectRule, Position, RequestParts, Template, essence};
use crate::limits::Limits;
use scan::Spot;

/// Refuses a sealed field's (or TOTP variable's) `{{name}}` anywhere but a position a rule fills.
///
/// The refusal is [`Code::SecretReferenceInvalid`] with `meta.field` (the name), `meta.at` (the
/// kind of place: `body`, `query`, `header_name`, ...) and one `meta.allowed` per position whose
/// rule reads that field (`header:authorization`, `json:/auth/token`), or `none`.
pub fn check_placeholders(
    parts: &RequestParts,
    rules: &[InjectRule],
    fields: &Fields,
) -> Result<(), Refusal> {
    let filled: Vec<Position> = rules.iter().flat_map(InjectRule::positions).collect();
    let ours = |name: &str| {
        fields.sealed(name).is_some()
            || rules
                .iter()
                .any(|r| matches!(r, InjectRule::Totp { into, .. } if into == name))
    };
    let mut refused: Option<Refusal> = None;
    scan::each_text(parts, &mut |spot, text, encoded| {
        if refused.is_some() {
            return;
        }
        // The place is worked out for a name of ours only, and once for a text: a pointer to a
        // string deep in a large body is as long as the way there.
        let mut place: Option<Spot> = None;
        for (_, name) in scan::find(text, encoded).filter(|(_, name)| ours(name)) {
            let spot = place.get_or_insert_with(spot);
            let at_rule = matches!(spot, Spot::At(p) if filled.contains(p));
            if !at_rule {
                refused = Some(refusal(name, spot, rules));
                return;
            }
        }
    });
    refused.map_or(Ok(()), Err)
}

fn refusal(name: &str, spot: &Spot, rules: &[InjectRule]) -> Refusal {
    let mut out = Refusal::from(Code::SecretReferenceInvalid)
        .with_meta("field", name)
        .with_meta("at", spot.kind());
    let allowed: Vec<String> = rules
        .iter()
        .filter(|rule| reads(rule, name))
        .flat_map(InjectRule::positions)
        .filter(|p| *p != Position::SqlLogin)
        .map(|p| p.to_string())
        .collect();
    if allowed.is_empty() {
        return out.with_meta("allowed", "none");
    }
    for position in allowed {
        out = out.with_meta("allowed", position);
    }
    out
}

/// True when `rule` puts `name` into the request: its template reads it, or it is a `basic`
/// field.
fn reads(rule: &InjectRule, name: &str) -> bool {
    if let InjectRule::Basic { username, password } = rule {
        return username == name || password == name;
    }
    rule.template()
        .and_then(|text| Template::parse(text).ok())
        .is_some_and(|t| t.vars().any(|v| v == name))
}

/// Replaces every `{{name}}` of an `agent` field, wherever the agent wrote it: path and query
/// (percent-encoded), headers, a JSON body's strings and keys (escaped for JSON), a form body
/// (percent-encoded), any other body as text. Every other byte stays as the agent wrote it. Run
/// it after [`check_placeholders`]. Answers the names it filled.
///
/// # Errors
///
/// `X_HOST_RESPONSE_TOO_LARGE` with `meta.side` `request` when the values written add up to more
/// than the request body cap: `{{a}}` is five bytes and its value may be four thousand.
pub fn fill_agent_placeholders(
    parts: &mut RequestParts,
    fields: &Fields,
    limits: &Limits,
) -> Result<BTreeSet<String>, Refusal> {
    let filler = Filler {
        fields,
        filled: RefCell::new(BTreeSet::new()),
        written: Cell::new(0),
        limits,
    };
    let plain = |name: &str| filler.value(name, <[u8]>::to_vec);
    let encoded = |name: &str| filler.value(name, |v| percent_encode(v, true).to_vec());
    let text =
        |bytes: Zeroizing<Vec<u8>>| Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned());

    for segment in parts.segments_mut() {
        if let Some(new) = scan::replace(segment.as_bytes(), true, &encoded) {
            *segment = text(new);
        }
    }
    for pair in parts.query_mut() {
        if let Some(new) = scan::replace(pair.name.as_bytes(), true, &encoded) {
            pair.name = text(new).to_string();
        }
        if let Some(value) = &mut pair.value
            && let Some(new) = scan::replace(value.as_bytes(), true, &encoded)
        {
            *value = text(new);
        }
    }
    for (_, value) in &mut parts.headers {
        if let Some(new) = scan::replace(value.as_bytes(), false, &plain) {
            *value = text(new);
        }
    }
    if let Some(body) = parts.body.as_mut() {
        let kind = essence(&body.content_type);
        // Two braces in a row stand only inside a string of a JSON text, so the text is filled
        // as it is, never read and written again: a long number would come back rounded.
        let json = (kind == "application/json" || kind.ends_with("+json"))
            && serde_json::from_slice::<IgnoredAny>(&body.bytes).is_ok();
        let escaped = |name: &str| filler.value(name, json_text);
        let form = kind == "application/x-www-form-urlencoded";
        let fill: &dyn Fn(&str) -> Option<Vec<u8>> = match (json, form) {
            (true, _) => &escaped,
            (_, true) => &encoded,
            _ => &plain,
        };
        if let Some(new) = scan::replace(&body.bytes, form, fill) {
            body.bytes = new;
        }
    }
    filler.limits.check_request_body(filler.written.get())?;
    Ok(filler.filled.into_inner())
}

/// The values of one fill, and how much they came to.
struct Filler<'a> {
    fields: &'a Fields,
    filled: RefCell<BTreeSet<String>>,
    written: Cell<usize>,
    limits: &'a Limits,
}

impl Filler<'_> {
    /// The plain value of `name` as `encode` writes it, or `None` for a name that has none, and
    /// once the cap is passed: the fill is then refused, so the rest is not built.
    fn value(&self, name: &str, encode: impl Fn(&[u8]) -> Vec<u8>) -> Option<Vec<u8>> {
        let value = self.fields.agent(name)?;
        self.limits.check_request_body(self.written.get()).ok()?;
        let value = encode(value.as_bytes());
        self.written.set(self.written.get() + value.len());
        if !self.filled.borrow().contains(name) {
            self.filled.borrow_mut().insert(name.to_owned());
        }
        Some(value)
    }
}

/// `value` as it stands inside a JSON string, without the quotes. An `agent` value is text.
fn json_text(value: &[u8]) -> Vec<u8> {
    let quoted = serde_json::to_vec(&String::from_utf8_lossy(value)).unwrap_or_default();
    quoted
        .get(1..quoted.len().saturating_sub(1))
        .unwrap_or_default()
        .to_vec()
}
