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

use std::cell::RefCell;
use std::collections::BTreeSet;

use bma_types::Code;
use serde_json::Value;
use zeroize::Zeroizing;

pub use known_keys::{KnownKey, looks_like_known_key};

use crate::error::Refusal;
use crate::forms::percent_encode;
use crate::inject_plan::{
    Fields, InjectRule, Position, RequestBody, RequestParts, Template, essence,
};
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
        for (_, name) in scan::find(text, encoded) {
            let at_rule = matches!(&spot, Spot::At(p) if filled.contains(p));
            if ours(&name) && !at_rule {
                refused = Some(refusal(&name, &spot, rules));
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
/// (percent-encoded), headers, a JSON body's strings and keys (re-serialized), a form body
/// (percent-encoded), any other body as text. Run it after [`check_placeholders`]. A JSON body
/// that does not parse is filled as text. Answers the names it filled: with none, the request
/// goes out byte for byte as the agent sent it.
pub fn fill_agent_placeholders(parts: &mut RequestParts, fields: &Fields) -> BTreeSet<String> {
    let filled = RefCell::new(BTreeSet::new());
    let value = |name: &str| {
        let value = fields.agent(name)?;
        filled.borrow_mut().insert(name.to_owned());
        Some(value.as_bytes())
    };
    let plain = |name: &str| value(name).map(<[u8]>::to_vec);
    let encoded = |name: &str| value(name).map(|v| percent_encode(v, true).to_vec());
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
        fill_body(body, &plain, &encoded);
    }
    filled.into_inner()
}

type Fill<'a> = &'a dyn Fn(&str) -> Option<Vec<u8>>;

fn fill_body(body: &mut RequestBody, plain: Fill<'_>, encoded: Fill<'_>) {
    let kind = essence(&body.content_type);
    let json = kind == "application/json" || kind.ends_with("+json");
    if json && let Ok(mut doc) = serde_json::from_slice::<Value>(&body.bytes) {
        if scan::fill_json(&mut doc, plain)
            && let Ok(bytes) = serde_json::to_vec(&doc)
        {
            body.bytes = Zeroizing::new(bytes);
        }
        return;
    }
    let form = kind == "application/x-www-form-urlencoded";
    let fill = if form { encoded } else { plain };
    if let Some(new) = scan::replace(&body.bytes, form, fill) {
        body.bytes = new;
    }
}
