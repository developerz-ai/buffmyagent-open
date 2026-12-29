//! JSON text as the text it is: the members of an object and the elements of an array, each value
//! a slice of the text and never read into anything. For what must stay as it was written: a body
//! about to be sent, the id of a client's message.
//!
//! The syntax is `serde_json`'s to judge, on the whole text and before the walk, which only
//! finds where a value starts and ends.

use std::borrow::Cow;
use std::ops::Range;

use serde::de::IgnoredAny;

/// A member of an object: its key, escapes resolved, and the text of its value.
pub type Member<'t> = (Cow<'t, str>, &'t str);

/// The members of the object `text`, in order, a key given twice included. `None` when `text` is
/// not JSON or not an object.
#[must_use]
pub fn members(text: &str) -> Option<Vec<Member<'_>>> {
    each_member(text)?.collect()
}

/// [`members`] one at a time, for a text whose list would be many times its size. `None` for a
/// member whose key is no string (half a surrogate pair): `text` is then no JSON either.
pub fn each_member(text: &str) -> Option<impl Iterator<Item = Option<Member<'_>>>> {
    let mut reader = opened(text, b'{')?;
    Some(std::iter::from_fn(move || {
        (reader.peek() == Some(b'"')).then(|| {
            let key = key_of(&text[reader.string()])?;
            reader.take(b':');
            let value = reader.value(text);
            reader.take(b',');
            Some((key, value))
        })
    }))
}

/// The elements of the array `text`, in order and one at a time. `None` when `text` is not JSON or
/// not an array.
pub fn elements(text: &str) -> Option<impl Iterator<Item = &str>> {
    let mut reader = opened(text, b'[')?;
    Some(std::iter::from_fn(move || {
        (!matches!(reader.peek(), None | Some(b']'))).then(|| {
            let element = reader.value(text);
            reader.take(b',');
            element
        })
    }))
}

/// A reader inside the value `text`, when that starts with `bracket` and is JSON.
fn opened(text: &str, bracket: u8) -> Option<Reader<'_>> {
    let mut reader = Reader {
        text: text.as_bytes(),
        at: 0,
    };
    let json = reader.take(bracket) && serde_json::from_str::<IgnoredAny>(text).is_ok();
    json.then_some(reader)
}

/// The key written as `quoted`, borrowed unless it holds an escape. `None` for half a surrogate
/// pair, which no string holds.
fn key_of(quoted: &str) -> Option<Cow<'_, str>> {
    if quoted.contains('\\') {
        return serde_json::from_str(quoted).ok().map(Cow::Owned);
    }
    Some(Cow::Borrowed(quoted.trim_matches('"')))
}

/// A walk over text that is known to be JSON. It never reads past the end: a broken text ends
/// the walk with a pointer unplaced, which is a refusal.
pub(crate) struct Reader<'t> {
    pub(crate) text: &'t [u8],
    pub(crate) at: usize,
}

impl Reader<'_> {
    pub(crate) fn peek(&mut self) -> Option<u8> {
        while matches!(self.text.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
        self.text.get(self.at).copied()
    }

    /// Takes the next byte that is not white space when it is `expected`.
    pub(crate) fn take(&mut self, expected: u8) -> bool {
        let found = self.peek() == Some(expected);
        self.at += usize::from(found);
        found
    }

    /// The bytes of the string that starts here, its quotes included.
    pub(crate) fn string(&mut self) -> Range<usize> {
        let start = self.at;
        self.at += 1;
        while let Some(byte) = self.text.get(self.at) {
            self.at += match byte {
                b'\\' => 2,
                _ => 1,
            };
            if *byte == b'"' {
                break;
            }
        }
        start..self.at.min(self.text.len())
    }

    /// Passes over one value of any kind.
    pub(crate) fn skip(&mut self) {
        let mut depth = 0usize;
        while let Some(byte) = self.peek() {
            match byte {
                b'"' => drop(self.string()),
                b'{' | b'[' => {
                    depth += 1;
                    self.at += 1;
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                    self.at += 1;
                }
                b',' | b':' => {
                    self.at += 1;
                    continue;
                }
                _ => {
                    let rest = &self.text[self.at..];
                    let end = rest.iter().position(|b| b",:]} \t\r\n".contains(b));
                    self.at += end.unwrap_or(rest.len());
                }
            }
            if depth == 0 {
                return;
            }
        }
    }

    /// The text of the value that starts here. `text` is the text this reader walks.
    fn value<'v>(&mut self, text: &'v str) -> &'v str {
        self.peek();
        let start = self.at;
        self.skip();
        &text[start..self.at]
    }
}

#[cfg(test)]
mod tests {
    use super::{elements, members};

    fn read(text: &str) -> Option<Vec<(String, &str)>> {
        let members = members(text)?.into_iter();
        Some(members.map(|(key, v)| (key.into_owned(), v)).collect())
    }

    #[test]
    fn every_value_is_the_text_it_was_written_as() {
        let text =
            " { \"a\" : 1.50 ,\"b\":[1, {\"c\":\"]}\"}] , \"\\u0061\":\"\\\\\\\"\",\"\":null }\n";
        let expected = [
            ("a", "1.50"),
            ("b", "[1, {\"c\":\"]}\"}]"),
            ("a", "\"\\\\\\\"\""),
            ("", "null"),
        ];
        let expected = expected.map(|(key, value)| (key.to_owned(), value));
        assert_eq!(read(text).unwrap(), expected);
        let listed: Vec<&str> = elements("[ 1e2 , [ ] ,\"é,\"]").unwrap().collect();
        assert_eq!(listed, ["1e2", "[ ]", "\"é,\""]);
        assert!(read("{}").unwrap().is_empty() && elements("[ ]").unwrap().next().is_none());
    }

    #[test]
    fn what_is_not_the_asked_for_json_has_no_parts() {
        for text in [
            "",
            "{",
            "[]",
            "1",
            "{\"a\":1,}",
            "{\"a\":1}{}",
            "{a:1}",
            "{\"\\ud800\":1}",
            "\u{feff}{}",
        ] {
            assert_eq!(read(text), None, "{text}");
        }
        for text in ["", "[", "{}", "[1,]", "[1][", "\"[]\""] {
            assert!(elements(text).is_none(), "{text}");
        }
    }
}
