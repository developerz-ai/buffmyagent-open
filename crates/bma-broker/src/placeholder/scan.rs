//! Finding and replacing `{{name}}` in agent-written text, by position.

use std::ops::Range;

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::inject_plan::{MAX_NAME, Position, RequestParts, essence, form_pairs, percent_decode};

/// Where the agent wrote a text. A spot that is a [`Position`] can be the place a rule fills.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Spot {
    /// A place a rule could fill.
    At(Position),
    /// Somewhere no rule fills: a name, a JSON key, an opaque body. The kind only.
    Elsewhere(&'static str),
}

impl Spot {
    /// The kind, for `meta.at`: never the text, never an agent-chosen name.
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Spot::At(Position::Header(_)) => "header",
            Spot::At(Position::Query(_)) => "query",
            Spot::At(Position::Path(_)) => "path",
            Spot::At(Position::Json(_)) => "json",
            Spot::At(Position::Form(_)) => "form",
            Spot::At(Position::SqlLogin) => "sql_login",
            Spot::Elsewhere(kind) => kind,
        }
    }
}

/// Every `{{name}}` in `text`, with its byte range. With `encoded`, a brace may also be written
/// `%7B` / `%7D` (any case), as a URL parser writes it in a path.
pub(crate) fn find(text: &[u8], encoded: bool) -> Vec<(Range<usize>, String)> {
    let brace = |at: usize, plain: u8, hex: &[u8; 2]| -> usize {
        match text.get(at) {
            Some(b) if *b == plain => 1,
            Some(b'%') if encoded => text
                .get(at + 1..at + 3)
                .filter(|pair| pair.eq_ignore_ascii_case(hex))
                .map_or(0, |_| 3),
            _ => 0,
        }
    };
    // Two braces in a row: their length in bytes, or 0.
    let double = |at: usize, plain: u8, hex: &[u8; 2]| -> usize {
        let one = brace(at, plain, hex);
        let two = if one > 0 {
            brace(at + one, plain, hex)
        } else {
            0
        };
        if two > 0 { one + two } else { 0 }
    };
    let mut found = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let open = double(at, b'{', b"7B");
        if open == 0 {
            at += 1;
            continue;
        }
        let start = at + open;
        let len = text[start..]
            .iter()
            .take(MAX_NAME + 1)
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
            .count();
        let close = double(start + len, b'}', b"7D");
        let name = String::from_utf8_lossy(&text[start..start + len]).into_owned();
        if len > 0 && close > 0 && crate::inject_plan::is_name(&name) {
            let end = start + len + close;
            found.push((at..end, name));
            at = end;
        } else {
            at += 1;
        }
    }
    found
}

/// `text` with each `{{name}}` that `value` knows replaced by `value(name)`; `None` when
/// nothing was replaced.
pub(crate) fn replace(
    text: &[u8],
    encoded: bool,
    value: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut cursor = 0;
    let mut changed = false;
    for (range, name) in find(text, encoded) {
        if let Some(bytes) = value(&name) {
            out.extend_from_slice(&text[cursor..range.start]);
            out.extend_from_slice(&bytes);
            cursor = range.end;
            changed = true;
        }
    }
    out.extend_from_slice(&text[cursor..]);
    changed.then_some(out)
}

/// Calls `visit` with every agent-written text of `parts`, its spot, and whether braces may be
/// percent-encoded there.
pub(crate) fn each_text(parts: &RequestParts, visit: &mut dyn FnMut(Spot, &[u8], bool)) {
    for (index, segment) in parts.segments().iter().enumerate() {
        let spot = u16::try_from(index)
            .map(|i| Spot::At(Position::Path(i)))
            .unwrap_or(Spot::Elsewhere("path"));
        visit(spot, segment.as_bytes(), true);
    }
    for pair in parts.query() {
        visit(Spot::Elsewhere("query_name"), pair.name.as_bytes(), true);
        if let Some(value) = &pair.value {
            let name = decoded(pair.name.as_bytes());
            visit(Spot::At(Position::Query(name)), value.as_bytes(), true);
        }
    }
    for (name, value) in parts.headers() {
        visit(Spot::Elsewhere("header_name"), name.as_bytes(), false);
        visit(
            Spot::At(Position::Header(name.clone())),
            value.as_bytes(),
            false,
        );
    }
    let Some(body) = parts.body() else { return };
    let kind = essence(&body.content_type);
    if kind == "application/json" || kind.ends_with("+json") {
        if let Ok(doc) = serde_json::from_slice::<Value>(&body.bytes) {
            walk(&doc, &mut String::new(), visit);
            return;
        }
    } else if kind == "application/x-www-form-urlencoded" {
        for (name, value) in form_pairs(&body.bytes) {
            visit(Spot::Elsewhere("form_name"), name, true);
            if let Some(value) = value {
                visit(Spot::At(Position::Form(decoded(name))), value, true);
            }
        }
        return;
    }
    visit(Spot::Elsewhere("body"), &body.bytes, false);
}

fn decoded(name: &[u8]) -> String {
    String::from_utf8_lossy(&percent_decode(name)).into_owned()
}

fn walk(value: &Value, pointer: &mut String, visit: &mut dyn FnMut(Spot, &[u8], bool)) {
    match value {
        Value::String(text) => visit(
            Spot::At(Position::Json(pointer.clone())),
            text.as_bytes(),
            false,
        ),
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let keep = pointer.len();
                pointer.push_str(&format!("/{index}"));
                walk(item, pointer, visit);
                pointer.truncate(keep);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                visit(Spot::Elsewhere("json_key"), key.as_bytes(), false);
                let keep = pointer.len();
                pointer.push('/');
                pointer.push_str(&key.replace('~', "~0").replace('/', "~1"));
                walk(item, pointer, visit);
                pointer.truncate(keep);
            }
        }
        _ => {}
    }
}

/// Replaces in every string and key of a JSON document; true when something changed.
pub(crate) fn fill_json(value: &mut Value, fill: &dyn Fn(&str) -> Option<Vec<u8>>) -> bool {
    let text_fill = |text: &str| -> Option<String> {
        replace(text.as_bytes(), false, fill).map(|b| String::from_utf8_lossy(&b).into_owned())
    };
    match value {
        Value::String(text) => match text_fill(text) {
            Some(new) => {
                *text = new;
                true
            }
            None => false,
        },
        Value::Array(items) => items
            .iter_mut()
            .fold(false, |c, item| fill_json(item, fill) | c),
        Value::Object(map) => {
            let mut changed = false;
            let old = std::mem::take(map);
            let mut new = Map::new();
            for (key, mut item) in old {
                changed |= fill_json(&mut item, fill);
                let key = text_fill(&key).inspect(|_| changed = true).unwrap_or(key);
                new.insert(key, item);
            }
            *map = new;
            changed
        }
        _ => false,
    }
}
