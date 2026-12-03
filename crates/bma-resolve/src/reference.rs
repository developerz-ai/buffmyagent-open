//! The three reference schemes. Anything outside this grammar is `X_SECRET_REFERENCE_INVALID`,
//! and the refusal never carries the text it refused.
//!
//! | Scheme | Form |
//! |---|---|
//! | `bma` | `bma://<name>`, `name` of `[a-z0-9][a-z0-9-]{0,62}` |
//! | `op` | `op://<vault>/<item>/<field>` or `op://<vault>/<item>/<section>/<field>` |
//! | `bw` | `bw://<project>/<secret>/<field>`, `field` is `value` or `note` |
//!
//! An `op` or `bw` part is 1 to 128 characters after percent-decoding once, with no `/`, `?`,
//! `#`, `%` left, no control character and no part that is `.` or `..`.

use std::fmt;
use std::str::FromStr;

use bma_types::Code;

const MAX_PART: usize = 128;

/// The field a `bw://` reference reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BwField {
    /// The secret's value.
    Value,
    /// The secret's note.
    Note,
}

/// A parsed reference. `Debug` names the scheme only: the path of a reference can itself be
/// sensitive, so it is never printed or logged (log the item id instead).
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Reference {
    /// A value we hold.
    Bma {
        /// The name, unique per org.
        name: String,
    },
    /// 1Password.
    Op {
        /// The vault.
        vault: String,
        /// The item.
        item: String,
        /// The section, when the reference names one.
        section: Option<String>,
        /// The field.
        field: String,
    },
    /// Bitwarden Secrets Manager.
    Bw {
        /// The project.
        project: String,
        /// The secret.
        secret: String,
        /// The field.
        field: BwField,
    },
}

impl fmt::Debug for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self {
            Self::Bma { .. } => "bma",
            Self::Op { .. } => "op",
            Self::Bw { .. } => "bw",
        };
        write!(f, "Reference({scheme}://[path])")
    }
}

fn is_bma_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn hex_value(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

/// One part of an `op` or `bw` path: percent-decoded once, then checked.
fn part(raw: &str) -> Result<String, Code> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let high = bytes.get(at + 1).copied().and_then(hex_value);
            let low = bytes.get(at + 2).copied().and_then(hex_value);
            let (Some(high), Some(low)) = (high, low) else {
                return Err(Code::SecretReferenceInvalid);
            };
            decoded.push(high << 4 | low);
            at += 3;
        } else {
            decoded.push(byte);
            at += 1;
        }
    }
    let text = String::from_utf8(decoded).map_err(|_| Code::SecretReferenceInvalid)?;
    let allowed = |c: char| !c.is_control() && !matches!(c, '/' | '?' | '#' | '%' | '\\');
    let fits = (1..=MAX_PART).contains(&text.chars().count())
        && text.chars().all(allowed)
        && text != "."
        && text != "..";
    fits.then_some(text).ok_or(Code::SecretReferenceInvalid)
}

impl FromStr for Reference {
    type Err = Code;

    fn from_str(text: &str) -> Result<Self, Code> {
        // `?` and `#` are refused before splitting: a query or fragment is never part of a path.
        if text.contains(['?', '#']) {
            return Err(Code::SecretReferenceInvalid);
        }
        if let Some(name) = text.strip_prefix("bma://") {
            return is_bma_name(name)
                .then(|| Self::Bma {
                    name: name.to_owned(),
                })
                .ok_or(Code::SecretReferenceInvalid);
        }
        if let Some(path) = text.strip_prefix("op://") {
            let parts = path.split('/').map(part).collect::<Result<Vec<_>, _>>()?;
            return match <[String; 3]>::try_from(parts) {
                Ok([vault, item, field]) => Ok(Self::Op {
                    vault,
                    item,
                    section: None,
                    field,
                }),
                Err(parts) => match <[String; 4]>::try_from(parts) {
                    Ok([vault, item, section, field]) => Ok(Self::Op {
                        vault,
                        item,
                        section: Some(section),
                        field,
                    }),
                    Err(_) => Err(Code::SecretReferenceInvalid),
                },
            };
        }
        if let Some(path) = text.strip_prefix("bw://") {
            let parts = path.split('/').map(part).collect::<Result<Vec<_>, _>>()?;
            let [project, secret, field] =
                <[String; 3]>::try_from(parts).map_err(|_| Code::SecretReferenceInvalid)?;
            let field = match field.as_str() {
                "value" => BwField::Value,
                "note" => BwField::Note,
                _ => return Err(Code::SecretReferenceInvalid),
            };
            return Ok(Self::Bw {
                project,
                secret,
                field,
            });
        }
        Err(Code::SecretReferenceInvalid)
    }
}
