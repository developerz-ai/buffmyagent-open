//! The words of a MySQL statement that stand apart from the `(` after them. MySQL and `MariaDB` read
//! `COUNT(*)` as the built-in function, and the word in `COUNT (*)` as any other name: a stored
//! function's.

use sqlparser::tokenizer::{Location, Span, Token, TokenWithSpan};

/// Each such word in lower case, with its place in the text.
#[derive(Default)]
pub(super) struct Apart(Vec<(Location, String)>);

impl Apart {
    /// The unquoted words of `tokens` whose `(` does not start where they end. By their places, not by
    /// the tokens between them: a version comment (`/*!50000*/`) with nothing in it leaves none.
    pub(super) fn of(tokens: &[TokenWithSpan]) -> Self {
        let mut found = Vec::new();
        let mut last: Option<(Span, &str)> = None;
        for TokenWithSpan { token, span } in tokens {
            match token {
                Token::Whitespace(_) => {}
                Token::Word(word) if word.quote_style.is_none() => {
                    last = Some((*span, &word.value));
                }
                Token::LParen => {
                    if let Some((word, name)) = last.take()
                        && word.end != span.start
                    {
                        found.push((word.start, name.to_ascii_lowercase()));
                    }
                }
                _ => last = None,
            }
        }
        Self(found)
    }

    /// Whether the word at `place` is one.
    pub(super) fn at(&self, place: Location) -> bool {
        self.0.iter().any(|(at, _)| *at == place)
    }

    /// Whether one of `words` is.
    pub(super) fn any_of(&self, words: &[&str]) -> bool {
        self.0
            .iter()
            .any(|(_, word)| words.contains(&word.as_str()))
    }
}

#[cfg(test)]
#[path = "apart_tests.rs"]
mod tests;
