//! Finding and replacing `{{name}}` in agent-written text, by position.

use std::fmt;
use std::ops::Range;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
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
pub(crate) fn find(text: &[u8], encoded: bool) -> impl Iterator<Item = (Range<usize>, &str)> {
    let brace = move |at: usize, plain: u8, hex: &[u8; 2]| -> usize {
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
    let double = move |at: usize, plain: u8, hex: &[u8; 2]| -> usize {
        let one = brace(at, plain, hex);
        let two = if one > 0 {
            brace(at + one, plain, hex)
        } else {
            0
        };
        if two > 0 { one + two } else { 0 }
    };
    let mut at = 0;
    std::iter::from_fn(move || {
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
            let name = std::str::from_utf8(&text[start..start + len]).unwrap_or_default();
            if close > 0 && crate::inject_plan::is_name(name) {
                let found = at..start + len + close;
                at = found.end;
                return Some((found, name));
            }
            at += 1;
        }
        None
    })
}

/// `text` with each `{{name}}` that `value` knows replaced by `value(name)`; `None` when
/// nothing was replaced.
pub(crate) fn replace(
    text: &[u8],
    encoded: bool,
    value: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    let mut cursor = 0;
    let mut changed = false;
    for (range, name) in find(text, encoded) {
        if let Some(bytes) = value(name) {
            out.extend_from_slice(&text[cursor..range.start]);
            out.extend_from_slice(&bytes);
            cursor = range.end;
            changed = true;
        }
    }
    changed.then(|| {
        out.extend_from_slice(&text[cursor..]);
        out
    })
}

/// What is called with a text: where it stands, worked out only when it is asked for, the text,
/// and whether braces may be percent-encoded there.
type Visit<'v> = &'v mut dyn FnMut(&dyn Fn() -> Spot, &[u8], bool);

/// Calls `visit` with every agent-written text of `parts`.
pub(crate) fn each_text(parts: &RequestParts, visit: Visit<'_>) {
    for (index, segment) in parts.segments().iter().enumerate() {
        let spot = || {
            u16::try_from(index)
                .map(|i| Spot::At(Position::Path(i)))
                .unwrap_or(Spot::Elsewhere("path"))
        };
        visit(&spot, segment.as_bytes(), true);
    }
    for pair in parts.query() {
        let name = || Spot::Elsewhere("query_name");
        visit(&name, pair.name.as_bytes(), true);
        if let Some(value) = &pair.value {
            let spot = || Spot::At(Position::Query(decoded(pair.name.as_bytes())));
            visit(&spot, value.as_bytes(), true);
        }
    }
    for (name, value) in parts.headers() {
        visit(&|| Spot::Elsewhere("header_name"), name.as_bytes(), false);
        let spot = || Spot::At(Position::Header(name.clone()));
        visit(&spot, value.as_bytes(), false);
    }
    let Some(body) = parts.body() else { return };
    let kind = essence(&body.content_type);
    if kind == "application/json" || kind.ends_with("+json") {
        let mut reader = serde_json::Deserializer::from_slice(&body.bytes);
        let walk = Walk {
            pointer: &mut String::new(),
            visit: &mut *visit,
        };
        // A text that is not JSON to its end, or nested too deep to walk, is read as text below:
        // no name in it is passed over.
        if walk.deserialize(&mut reader).is_ok() && reader.end().is_ok() {
            return;
        }
    } else if kind == "application/x-www-form-urlencoded" {
        for (name, value) in form_pairs(&body.bytes) {
            visit(&|| Spot::Elsewhere("form_name"), name, true);
            if let Some(value) = value {
                visit(&|| Spot::At(Position::Form(decoded(name))), value, true);
            }
        }
        return;
    }
    visit(&|| Spot::Elsewhere("body"), &body.bytes, false);
}

fn decoded(name: &[u8]) -> String {
    String::from_utf8_lossy(&percent_decode(name)).into_owned()
}

/// Visits every string and key of a JSON text as it is read: no tree of it is built, and a
/// repeated key is visited each time.
struct Walk<'w, 'v> {
    /// The pointer to the value that is read next.
    pointer: &'w mut String,
    visit: Visit<'v>,
}

impl Walk<'_, '_> {
    /// Reads the value `name` leads to with `read`, one step down the pointer.
    fn down<T>(&mut self, name: &str, read: impl FnOnce(Walk<'_, '_>) -> T) -> T {
        let keep = self.pointer.len();
        self.pointer.push('/');
        for c in name.chars() {
            match c {
                '~' => self.pointer.push_str("~0"),
                '/' => self.pointer.push_str("~1"),
                other => self.pointer.push(other),
            }
        }
        let answer = read(Walk {
            pointer: &mut *self.pointer,
            visit: &mut *self.visit,
        });
        self.pointer.truncate(keep);
        answer
    }
}

impl<'de> DeserializeSeed<'de> for Walk<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<(), D::Error> {
        from.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_str<E>(self, text: &str) -> Result<(), E> {
        let pointer = &*self.pointer;
        let spot = || Spot::At(Position::Json(pointer.to_owned()));
        (self.visit)(&spot, text.as_bytes(), false);
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut items: A) -> Result<(), A::Error> {
        let mut index = 0usize;
        while self
            .down(&index.to_string(), |walk| items.next_element_seed(walk))?
            .is_some()
        {
            index += 1;
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut members: A) -> Result<(), A::Error> {
        while let Some(key) = members.next_key::<String>()? {
            (self.visit)(&|| Spot::Elsewhere("json_key"), key.as_bytes(), false);
            self.down(&key, |walk| members.next_value_seed(walk))?;
        }
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
}
