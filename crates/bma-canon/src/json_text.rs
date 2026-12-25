//! A strict JSON reader for text that will be canonicalized: MCP arguments, `jsonb` values and a
//! canonical request a verifier receives.
//!
//! A lenient parser keeps the last of two members with one name and says nothing; two parsers
//! that disagree on which one wins would sign different requests, so a duplicate key is refused.
//! Offsets in a refusal count UTF-16 code units, as the TypeScript reference does.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};

use zeroize::Zeroizing;

use crate::fault::{Fault, refuse};
use crate::jcs::{Json, MAX_DEPTH, TOO_DEEP};
use crate::raw::{Raw, Units, first_lone_surrogate, lossy, text_of};

/// Parses JSON text into a [`Json`], refusing a duplicate key, text after the value and a lone
/// surrogate. `field` names the text in a refusal.
///
/// # Errors
///
/// The first broken rule, with the offset where reading stopped.
pub fn parse_json_text(text: &str, field: &str) -> Result<Json, Fault> {
    let raw = read_raw(text, field)?;
    if let Some(fault) = first_lone_surrogate(&raw, field) {
        return Err(fault);
    }
    Ok(lossy(&raw))
}

/// Reads the text into strings of UTF-16 code units, so a lone surrogate is kept to be refused
/// where the serializer would meet it.
pub(crate) fn read_raw(text: &str, field: &str) -> Result<Raw, Fault> {
    // Sized once (a UTF-8 text never has more UTF-16 units than bytes), so growing it never frees
    // a copy of the text unwiped.
    let mut units: Zeroizing<Vec<u16>> = Zeroizing::new(Vec::with_capacity(text.len()));
    units.extend(text.encode_utf16());
    let mut reader = Reader {
        units: &units,
        at: 0,
        field,
    };
    let value = reader.read_value(0)?;
    reader.skip_whitespace();
    if reader.at == units.len() {
        Ok(value)
    } else {
        reader.fail("text after the JSON value")
    }
}

struct Reader<'a> {
    units: &'a [u16],
    at: usize,
    field: &'a str,
}

fn unit(char: char) -> u16 {
    u16::try_from(u32::from(char)).unwrap_or(u16::MAX)
}

impl Reader<'_> {
    fn fail<T>(&self, reason: &str) -> Result<T, Fault> {
        refuse(self.field, format!("{reason} at offset {}", self.at))
    }

    fn peek(&self) -> Option<u16> {
        self.units.get(self.at).copied()
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(0x20 | 0x09 | 0x0a | 0x0d)) {
            self.at += 1;
        }
    }

    fn take(&mut self, char: char) -> bool {
        if self.peek() == Some(unit(char)) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn take_word(&mut self, word: &str) -> bool {
        let wanted: Vec<u16> = word.encode_utf16().collect();
        let found = self.units.get(self.at..self.at + wanted.len()) == Some(&wanted[..]);
        if found {
            self.at += wanted.len();
        }
        found
    }

    fn read_escape(&mut self, out: &mut Vec<u16>) -> Result<(), Fault> {
        let char = self.peek();
        self.at += 1;
        let simple = match char.and_then(|unit| char::from_u32(u32::from(unit))) {
            Some('"') => Some(0x22),
            Some('\\') => Some(0x5c),
            Some('/') => Some(0x2f),
            Some('b') => Some(0x08),
            Some('f') => Some(0x0c),
            Some('n') => Some(0x0a),
            Some('r') => Some(0x0d),
            Some('t') => Some(0x09),
            _ => None,
        };
        if let Some(simple) = simple {
            out.push(simple);
            return Ok(());
        }
        // Read digit by digit: no copy of the escaped text is made.
        let hex = self.units.get(self.at..self.at + 4).and_then(|units| {
            units.iter().try_fold(0u16, |value, &unit| {
                let digit = char::from_u32(u32::from(unit))?.to_digit(16)?;
                Some(value << 4 | u16::try_from(digit).ok()?)
            })
        });
        match hex {
            Some(value) if char == Some(unit('u')) => {
                self.at += 4;
                out.push(value);
                Ok(())
            }
            _ => self.fail("bad escape"),
        }
    }

    /// The units up to the closing quote: an upper bound of the string's length, since an
    /// escape is never shorter than what it stands for.
    fn string_bound(&self) -> usize {
        let mut end = self.at;
        while let Some(&unit) = self.units.get(end) {
            match unit {
                0x22 => break,
                0x5c => end += 2,
                _ => end += 1,
            }
        }
        end.min(self.units.len()) - self.at
    }

    /// The string, in a buffer sized once so no reallocation leaves a copy behind.
    fn read_string(&mut self) -> Result<Units, Fault> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.string_bound()));
        loop {
            let Some(char) = self.peek() else {
                return self.fail("unterminated string");
            };
            self.at += 1;
            if char == 0x22 {
                return Ok(out);
            }
            if char == 0x5c {
                self.read_escape(&mut out)?;
            } else if char < 0x20 {
                return self.fail("raw control character in a string");
            } else {
                out.push(char);
            }
        }
    }

    fn digits(&self, from: usize) -> usize {
        let mut end = from;
        while matches!(self.units.get(end), Some(0x30..=0x39)) {
            end += 1;
        }
        end
    }

    /// `-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?`, each optional part taken only when whole.
    fn read_number(&mut self) -> Result<Raw, Fault> {
        let start = self.at;
        let mut end = start + usize::from(self.units.get(start) == Some(&0x2d));
        match self.units.get(end) {
            Some(0x30) => end += 1,
            Some(0x31..=0x39) => end = self.digits(end),
            _ => return self.fail("not a JSON value"),
        }
        if self.units.get(end) == Some(&0x2e) && self.digits(end + 1) > end + 1 {
            end = self.digits(end + 1);
        }
        if matches!(self.units.get(end), Some(0x65 | 0x45)) {
            let sign = usize::from(matches!(self.units.get(end + 1), Some(0x2b | 0x2d)));
            let first = end + 1 + sign;
            if self.digits(first) > first {
                end = self.digits(first);
            }
        }
        let text = Zeroizing::new(text_of(self.units.get(start..end).unwrap_or_default()));
        self.at = end;
        match text.parse::<f64>() {
            Ok(number) => Ok(Raw::Number(number)),
            Err(_) => self.fail("not a JSON value"),
        }
    }

    fn read_array(&mut self, depth: usize) -> Result<Raw, Fault> {
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.take(']') {
            return Ok(Raw::Array(items));
        }
        loop {
            items.push(self.read_value(depth + 1)?);
            self.skip_whitespace();
            if self.take(']') {
                return Ok(Raw::Array(items));
            }
            if !self.take(',') {
                return self.fail("expected , or ]");
            }
        }
    }

    fn read_object(&mut self, depth: usize) -> Result<Raw, Fault> {
        let mut members: Vec<(Units, Raw)> = Vec::new();
        // Key hashes to member indexes: no second copy of a key is kept.
        let mut seen: HashMap<u64, Vec<usize>> = HashMap::new();
        let state = RandomState::new();
        self.skip_whitespace();
        if self.take('}') {
            return Ok(Raw::Object(members));
        }
        loop {
            self.skip_whitespace();
            if !self.take('"') {
                return self.fail("expected a member name");
            }
            let key = self.read_string()?;
            let same_hash = seen.entry(state.hash_one(key.as_slice())).or_default();
            if same_hash.iter().any(|&index| members[index].0 == key) {
                return self.fail("duplicate key");
            }
            same_hash.push(members.len());
            self.skip_whitespace();
            if !self.take(':') {
                return self.fail("expected :");
            }
            let value = self.read_value(depth + 1)?;
            members.push((key, value));
            self.skip_whitespace();
            if self.take('}') {
                return Ok(Raw::Object(members));
            }
            if !self.take(',') {
                return self.fail("expected , or }");
            }
        }
    }

    fn read_value(&mut self, depth: usize) -> Result<Raw, Fault> {
        self.skip_whitespace();
        if self.take('"') {
            return self.read_string().map(Raw::String);
        }
        let object = self.take('{');
        if object || self.take('[') {
            if depth >= MAX_DEPTH {
                return self.fail(TOO_DEEP);
            }
            return if object {
                self.read_object(depth)
            } else {
                self.read_array(depth)
            };
        }
        for (word, value) in [
            ("true", Raw::Bool(true)),
            ("false", Raw::Bool(false)),
            ("null", Raw::Null),
        ] {
            if self.take_word(word) {
                return Ok(value);
            }
        }
        self.read_number()
    }
}
