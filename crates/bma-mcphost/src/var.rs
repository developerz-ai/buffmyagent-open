//! One variable of a server, as an approval and the server digest state it: a secret by name and
//! sealed item (`{ name, secret: true, item }`), or a literal by name and the SHA-256 of its value
//! (`{ name, value_sha256 }`). A literal's value is never kept; a secret's value is never seen.

use bma_types::ItemId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::env::EnvEntry;

/// A variable, as approved or as sent.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Var {
    /// The name.
    pub name: String,
    /// It is a secret (a reference to a sealed item).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret: bool,
    /// The sealed item a secret is; for an approval, `None` admits any item sealed for the
    /// connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<ItemId>,
    /// The lower-case hex SHA-256 of a literal's value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_sha256: Option<String>,
}

impl Var {
    /// A secret named `name`, of `item` when given.
    #[must_use]
    pub fn secret(name: &str, item: Option<ItemId>) -> Self {
        Self {
            name: name.to_owned(),
            secret: true,
            item,
            value_sha256: None,
        }
    }

    /// A literal named `name` with `value`.
    #[must_use]
    pub fn literal(name: &str, value: &str) -> Self {
        Self {
            name: name.to_owned(),
            secret: false,
            item: None,
            value_sha256: Some(hex::encode(Sha256::digest(value.as_bytes()))),
        }
    }

    /// The variable `entry` sends.
    #[must_use]
    pub fn of(entry: &EnvEntry) -> Self {
        match &entry.value {
            Some(value) => Self::literal(&entry.name, value),
            None => Self::secret(&entry.name, entry.item),
        }
    }

    /// Exactly one of a secret or a literal hash, the hash 64 lower-case hex digits.
    #[must_use]
    pub fn well_formed(&self) -> bool {
        match (&self.value_sha256, self.secret) {
            (None, true) => true,
            (Some(hash), false) => {
                self.item.is_none()
                    && hash.len() == 64
                    && hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            }
            _ => false,
        }
    }

    /// This approved variable admits `sent`: same name and kind, same literal value, and the same
    /// item when the approval names one.
    #[must_use]
    pub fn admits(&self, sent: &Var) -> bool {
        self.name == sent.name
            && self.secret == sent.secret
            && self.value_sha256 == sent.value_sha256
            && self.item.is_none_or(|item| sent.item == Some(item))
    }

    /// The digest's entry: a secret with its item, a literal with its hash.
    #[must_use]
    pub fn digest_entry(&self) -> Value {
        match &self.value_sha256 {
            Some(hash) => json!({ "name": self.name, "value_sha256": hash }),
            None => json!({
                "name": self.name,
                "secret": true,
                "item": self.item.map(|item| item.to_string()),
            }),
        }
    }
}
