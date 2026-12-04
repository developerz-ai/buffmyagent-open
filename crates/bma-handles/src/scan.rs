//! What the store learns about a body while it is written, in one pass and bounded memory: the
//! line count, sparse line starts, whether it is UTF-8, and for JSON the top-level shape and sparse
//! starts of the top-level array's elements. A read jumps to the nearest sample and scans from
//! there instead of from the start.
//!
//! The JSON tracking is structural (strings, escapes, brackets), not a full validation: the shape
//! is a hint, and a `pointer` read parses what it returns.

use crate::settings::MIB;

/// A sample every this many lines or elements.
const STRIDE: u64 = 1024;
/// And at least one every mebibyte, so a run of long items is never scanned whole.
const STRIDE_BYTES: u64 = MIB;
/// Bracket depth past which the shape is not tracked.
const DEPTH_MAX: usize = 512;
/// Top-level keys kept for `handle.stat`, and their bytes.
const KEYS_MAX: usize = 1000;
const KEY_BYTES_MAX: usize = 64 * 1024;
const KEY_MAX: usize = 1024;

/// `(index, byte offset of its first byte)`, ascending.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Samples(Vec<(u64, u64)>);

impl Samples {
    fn note(&mut self, index: u64, offset: u64) {
        let due = match self.0.last() {
            None => true,
            Some(&(_, last)) => {
                index.is_multiple_of(STRIDE) || offset.saturating_sub(last) >= STRIDE_BYTES
            }
        };
        if due {
            self.0.push((index, offset));
        }
    }

    /// The last sample at or before `index`.
    pub(crate) fn at_or_before(&self, index: u64) -> Option<(u64, u64)> {
        let after = self.0.partition_point(|&(at, _)| at <= index);
        after.checked_sub(1).map(|at| self.0[at])
    }
}

/// The top-level shape of a JSON body: names and counts, never values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// An object, with its first keys.
    Object {
        /// Keys in order, at most 1000.
        keys: Vec<String>,
        /// More keys exist than are listed.
        truncated: bool,
    },
    /// An array.
    Array {
        /// Its length.
        length: u64,
    },
}

/// What a finished scan knows.
#[derive(Clone, Debug, Default)]
pub(crate) struct Meta {
    pub bytes: u64,
    pub lines: u64,
    pub line_starts: Samples,
    pub utf8: bool,
    pub shape: Option<Shape>,
    /// Starts of the top-level array's elements.
    pub elements: Samples,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Start,
    Value,
    Done,
    Off,
}

/// The scanner, fed the plaintext in order.
pub(crate) struct Scanner {
    offset: u64,
    newlines: u64,
    last: Option<u8>,
    line_starts: Samples,
    utf8: bool,
    carry: Vec<u8>,
    state: State,
    top: u8,
    stack: Vec<u8>,
    in_string: bool,
    escape: bool,
    pending: bool,
    count: u64,
    elements: Samples,
    key: Option<Vec<u8>>,
    keys: Vec<String>,
    key_bytes: usize,
    truncated: bool,
}

impl Default for Scanner {
    fn default() -> Self {
        let mut line_starts = Samples::default();
        line_starts.note(0, 0);
        Self {
            offset: 0,
            newlines: 0,
            last: None,
            line_starts,
            utf8: true,
            carry: Vec::new(),
            state: State::Start,
            top: 0,
            stack: Vec::new(),
            in_string: false,
            escape: false,
            pending: false,
            count: 0,
            elements: Samples::default(),
            key: None,
            keys: Vec::new(),
            key_bytes: 0,
            truncated: false,
        }
    }
}

impl Scanner {
    /// Feeds the next bytes.
    pub(crate) fn feed(&mut self, data: &[u8]) {
        self.feed_utf8(data);
        for &byte in data {
            if byte == b'\n' {
                self.newlines += 1;
                self.line_starts.note(self.newlines, self.offset + 1);
            }
            if self.state != State::Off {
                self.json(byte);
            }
            self.offset += 1;
        }
        if let Some(&last) = data.last() {
            self.last = Some(last);
        }
    }

    fn feed_utf8(&mut self, data: &[u8]) {
        if !self.utf8 {
            return;
        }
        let joined;
        let text = if self.carry.is_empty() {
            data
        } else {
            joined = [std::mem::take(&mut self.carry).as_slice(), data].concat();
            joined.as_slice()
        };
        if let Err(error) = std::str::from_utf8(text) {
            match error.error_len() {
                None => self.carry = text[error.valid_up_to()..].to_vec(),
                Some(_) => self.utf8 = false,
            }
        }
    }

    fn json(&mut self, byte: u8) {
        if self.in_string {
            if let Some(key) = self.key.as_mut()
                && key.len() <= KEY_MAX
            {
                key.push(byte);
            }
            if self.escape {
                self.escape = false;
            } else if byte == b'\\' {
                self.escape = true;
            } else if byte == b'"' {
                self.in_string = false;
                self.finish_key();
            }
            return;
        }
        if byte.is_ascii_whitespace() {
            return;
        }
        match self.state {
            State::Start => self.start(byte),
            State::Value => self.value(byte),
            State::Done | State::Off => self.state = State::Off,
        }
    }

    fn start(&mut self, byte: u8) {
        if byte == b'[' || byte == b'{' {
            self.top = byte;
            self.stack.push(byte);
            self.state = State::Value;
            self.pending = true;
        } else {
            self.state = State::Off;
        }
    }

    fn value(&mut self, byte: u8) {
        if self.stack.len() == 1 && self.pending {
            if self.top == b'[' && byte != b']' {
                self.elements.note(self.count, self.offset);
                self.count += 1;
            } else if self.top == b'{' && byte == b'"' {
                self.key = Some(Vec::new());
            }
            self.pending = false;
        }
        match byte {
            b'"' => {
                if let Some(key) = self.key.as_mut() {
                    key.push(byte);
                }
                self.in_string = true;
            }
            b'[' | b'{' if self.stack.len() < DEPTH_MAX => self.stack.push(byte),
            b']' | b'}' => {
                let open = if byte == b']' { b'[' } else { b'{' };
                if self.stack.pop() != Some(open) {
                    self.state = State::Off;
                } else if self.stack.is_empty() {
                    self.state = State::Done;
                }
            }
            b',' if self.stack.len() == 1 => self.pending = true,
            b'[' | b'{' => self.state = State::Off,
            _ => {}
        }
    }

    fn finish_key(&mut self) {
        let Some(raw) = self.key.take() else {
            return;
        };
        let parsed = (raw.len() <= KEY_MAX)
            .then(|| serde_json::from_slice::<String>(&raw).ok())
            .flatten();
        match parsed {
            Some(key)
                if self.keys.len() < KEYS_MAX && self.key_bytes + key.len() <= KEY_BYTES_MAX =>
            {
                self.key_bytes += key.len();
                self.keys.push(key);
            }
            _ => self.truncated = true,
        }
    }

    /// What the scan found.
    pub(crate) fn finish(self) -> Meta {
        let trailing = matches!(self.last, Some(last) if last != b'\n');
        let shape = (self.state == State::Done).then_some(match self.top {
            b'{' => Shape::Object {
                keys: self.keys,
                truncated: self.truncated,
            },
            _ => Shape::Array { length: self.count },
        });
        Meta {
            bytes: self.offset,
            lines: self.newlines + u64::from(trailing),
            line_starts: self.line_starts,
            utf8: self.utf8 && self.carry.is_empty(),
            elements: if matches!(shape, Some(Shape::Array { .. })) {
                self.elements
            } else {
                Samples::default()
            },
            shape,
        }
    }
}
