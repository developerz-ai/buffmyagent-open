//! Rule templates: literal text with `{{name}}` references, nothing else.
//!
//! Parsing is strict. A `{{` without its `}}`, a `}}` without its `{{`, or a name outside
//! `[A-Za-z_][A-Za-z0-9_]*` refuses the rule: no nesting, no expressions, no filters. A single
//! `{` or `}` is literal text.

use bma_types::Code;

use super::fields::is_name;

/// The longest template, in bytes.
pub const MAX_TEMPLATE: usize = 1024;

/// One piece of a template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    /// Text written as is.
    Literal(String),
    /// A `{{name}}` reference.
    Var(String),
}

/// A parsed template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pieces: Vec<Piece>,
}

impl Template {
    /// Parses `text`. A malformed template is [`Code::SecretFormatUnsupported`]; the text is not
    /// echoed.
    pub fn parse(text: &str) -> Result<Self, Code> {
        if text.len() > MAX_TEMPLATE {
            return Err(Code::SecretFormatUnsupported);
        }
        let mut pieces = Vec::new();
        let mut rest = text;
        while !rest.is_empty() {
            let open = rest.find("{{");
            let close = rest.find("}}");
            match (open, close) {
                (None, None) => {
                    pieces.push(Piece::Literal(rest.to_owned()));
                    break;
                }
                (Some(open), Some(close)) if open < close => {
                    if open > 0 {
                        pieces.push(Piece::Literal(rest[..open].to_owned()));
                    }
                    let name = &rest[open + 2..close];
                    if !is_name(name) {
                        return Err(Code::SecretFormatUnsupported);
                    }
                    pieces.push(Piece::Var(name.to_owned()));
                    rest = &rest[close + 2..];
                }
                // `{{` with no `}}` after it, or a `}}` before any `{{`.
                _ => return Err(Code::SecretFormatUnsupported),
            }
        }
        Ok(Self { pieces })
    }

    /// The pieces, in order.
    #[must_use]
    pub fn pieces(&self) -> &[Piece] {
        &self.pieces
    }

    /// The names it references, in order, repeats included.
    pub fn vars(&self) -> impl Iterator<Item = &str> {
        self.pieces.iter().filter_map(|piece| match piece {
            Piece::Var(name) => Some(name.as_str()),
            Piece::Literal(_) => None,
        })
    }
}
