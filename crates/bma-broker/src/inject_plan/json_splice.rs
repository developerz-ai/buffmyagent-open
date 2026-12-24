//! Writing the `json_body` rules' strings into a JSON body by splicing: each value replaces the
//! bytes of the one it stands for, or is added as a last member of its object, and every other
//! byte stays as the agent sent it and a person approved it. A body read and written again would
//! not: a long number comes back rounded and a repeated key once.
//!
//! One pass over the text for all rules. A name on a pointer's way that its object holds twice
//! is refused: servers disagree on which of the two counts.

use std::ops::Range;

use bma_types::Code;
use serde::de::IgnoredAny;
use zeroize::Zeroizing;

/// A string for the member or element `pointer` names (RFC 6901, not the root).
pub(crate) type Write<'a> = (&'a str, &'a [u8]);

/// Where one write goes in the text.
enum Slot {
    /// Over the value that is there.
    Over(Range<usize>),
    /// Before the closing brace at this offset; `first` when the object is empty.
    Member { at: usize, first: bool },
}

/// A pointer on its way down: the write it belongs to and the names still ahead.
type Ahead<'p> = (usize, &'p [String]);

/// `text` with `writes` spliced in, or the index of the write that cannot be placed and why:
/// `X_BROKER_REQUEST_INVALID` for a text that is not JSON, a parent that does not exist or
/// cannot hold the name, or a repeated name; `X_SECRET_FORMAT_UNSUPPORTED` for a value that is
/// not text.
pub(crate) fn splice(
    text: &[u8],
    writes: &[Write<'_>],
) -> Result<Zeroizing<Vec<u8>>, (usize, Code)> {
    if serde_json::from_slice::<IgnoredAny>(text).is_err() {
        return Err((0, Code::BrokerRequestInvalid));
    }
    let pointers: Vec<Vec<String>> = writes.iter().map(|(p, _)| names_of(p)).collect();
    let ahead: Vec<Ahead<'_>> = pointers.iter().map(Vec::as_slice).enumerate().collect();
    let mut slots: Vec<Option<Slot>> = writes.iter().map(|_| None).collect();
    let mut reader = Reader { text, at: 0 };
    reader.descend(&ahead, &mut slots)?;
    let mut placed = Vec::with_capacity(writes.len());
    let mut room = text.len();
    for (index, slot) in slots.into_iter().enumerate() {
        let slot = slot.ok_or((index, Code::BrokerRequestInvalid))?;
        let value = std::str::from_utf8(writes[index].1)
            .map_err(|_| (index, Code::SecretFormatUnsupported))?;
        // A character is at most six bytes escaped, and has at least one: the buffer that holds
        // the values never moves.
        room += value.len() * 6 + writes[index].0.len() * 6 + 8;
        placed.push((index, slot, value));
    }
    placed.sort_by_key(|(_, slot, _)| match slot {
        Slot::Over(range) => range.start,
        Slot::Member { at, .. } => *at,
    });
    let mut out = Zeroizing::new(Vec::with_capacity(room));
    let mut copied = 0;
    let mut added = None;
    for (index, slot, value) in placed {
        let from = match slot {
            Slot::Over(range) => {
                out.extend_from_slice(&text[copied..range.start]);
                range.end
            }
            Slot::Member { at, first } => {
                out.extend_from_slice(&text[copied..at]);
                if !first || added == Some(at) {
                    out.push(b',');
                }
                added = Some(at);
                let name = pointers[index].last().map(String::as_str);
                string(name.unwrap_or_default(), &mut out).map_err(|code| (index, code))?;
                out.push(b':');
                at
            }
        };
        string(value, &mut out).map_err(|code| (index, code))?;
        copied = from;
    }
    out.extend_from_slice(&text[copied..]);
    Ok(out)
}

/// Appends `text` as a JSON string.
pub(crate) fn string(text: &str, out: &mut Vec<u8>) -> Result<(), Code> {
    serde_json::to_writer(out, text).map_err(|_| Code::BrokerRequestInvalid)
}

fn names_of(pointer: &str) -> Vec<String> {
    let names = pointer.split('/').skip(1);
    names
        .map(|name| name.replace("~1", "/").replace("~0", "~"))
        .collect()
}

/// An array index as RFC 6901 writes one: no sign, no leading zero.
fn index_of(name: &str) -> Option<usize> {
    let canonical = name == "0" || !name.starts_with(['0', '+']);
    name.parse().ok().filter(|_| canonical)
}

/// A walk over text that is known to be JSON. It never reads past the end: a broken text ends
/// the walk with a pointer unplaced, which is a refusal.
struct Reader<'t> {
    text: &'t [u8],
    at: usize,
}

impl Reader<'_> {
    fn peek(&mut self) -> Option<u8> {
        while matches!(self.text.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
        self.text.get(self.at).copied()
    }

    /// Takes the next byte that is not white space when it is `expected`.
    fn take(&mut self, expected: u8) -> bool {
        let found = self.peek() == Some(expected);
        self.at += usize::from(found);
        found
    }

    /// The bytes of the string that starts here, its quotes included.
    fn string(&mut self) -> Range<usize> {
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
    fn skip(&mut self) {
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

    /// Finds the slot of every write in `ahead` in the value that starts here.
    fn descend(
        &mut self,
        ahead: &[Ahead<'_>],
        slots: &mut [Option<Slot>],
    ) -> Result<(), (usize, Code)> {
        let kind = self.peek();
        if let Some((index, _)) = ahead.iter().find(|(_, names)| names.is_empty()) {
            let start = self.at;
            self.skip();
            slots[*index] = Some(Slot::Over(start..self.at));
            return Ok(());
        }
        match kind {
            Some(b'{') => self.object(ahead, slots),
            Some(b'[') => self.array(ahead, slots),
            _ => refuse_first(ahead),
        }
    }

    fn object(
        &mut self,
        ahead: &[Ahead<'_>],
        slots: &mut [Option<Slot>],
    ) -> Result<(), (usize, Code)> {
        self.at += 1;
        let mut seen = vec![false; ahead.len()];
        let mut first = true;
        while self.peek() == Some(b'"') {
            first = false;
            let key = self.string();
            let key: String = serde_json::from_slice(&self.text[key])
                .map_err(|_| (ahead[0].0, Code::BrokerRequestInvalid))?;
            self.take(b':');
            let is_here = |at: usize| ahead[at].1.first() == Some(&key);
            self.member(ahead, &mut seen, slots, is_here)?;
            self.take(b',');
        }
        let at = self.at;
        self.take(b'}');
        for ((index, names), seen) in ahead.iter().zip(seen) {
            if !seen {
                if names.len() != 1 {
                    return Err((*index, Code::BrokerRequestInvalid));
                }
                slots[*index] = Some(Slot::Member { at, first });
            }
        }
        Ok(())
    }

    fn array(
        &mut self,
        ahead: &[Ahead<'_>],
        slots: &mut [Option<Slot>],
    ) -> Result<(), (usize, Code)> {
        self.at += 1;
        let mut seen = vec![false; ahead.len()];
        // Read once: an array may hold millions of elements.
        let wanted: Vec<Option<usize>> = ahead
            .iter()
            .map(|(_, names)| names.first().and_then(|name| index_of(name)))
            .collect();
        let mut item = 0;
        while !matches!(self.peek(), None | Some(b']')) {
            self.member(ahead, &mut seen, slots, |at| wanted[at] == Some(item))?;
            self.take(b',');
            item += 1;
        }
        self.take(b']');
        match ahead.iter().zip(seen).find(|(_, seen)| !seen) {
            Some(((index, _), _)) => Err((*index, Code::BrokerRequestInvalid)),
            None => Ok(()),
        }
    }

    /// One member's or element's value: walked for the writes of `ahead` that `is_here` names by
    /// their place in it, else passed over.
    fn member(
        &mut self,
        ahead: &[Ahead<'_>],
        seen: &mut [bool],
        slots: &mut [Option<Slot>],
        is_here: impl Fn(usize) -> bool,
    ) -> Result<(), (usize, Code)> {
        let mut here = Vec::new();
        for (at, (index, names)) in ahead.iter().enumerate() {
            let Some((_, rest)) = names.split_first() else {
                continue;
            };
            if is_here(at) {
                if std::mem::replace(&mut seen[at], true) {
                    return Err((*index, Code::BrokerRequestInvalid));
                }
                here.push((*index, rest));
            }
        }
        if here.is_empty() {
            self.skip();
            return Ok(());
        }
        self.descend(&here, slots)
    }
}

fn refuse_first(ahead: &[Ahead<'_>]) -> Result<(), (usize, Code)> {
    match ahead.first() {
        Some((index, _)) => Err((*index, Code::BrokerRequestInvalid)),
        None => Ok(()),
    }
}
