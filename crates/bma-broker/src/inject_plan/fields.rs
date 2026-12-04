//! [`Fields`]: the values one call may use, by name. Sealed values come out of the opened item;
//! `agent` values are the plain ones the caller hands in from the connector row.

use std::collections::BTreeMap;
use std::fmt;

use bma_types::Code;

use crate::error::Refusal;
use crate::secret::SecretBytes;

/// The longest field or variable name.
pub const MAX_NAME: usize = 64;

/// The sealed and `agent` values of one item. A name is in one set at most.
///
/// `Debug` prints the names only, never a value.
#[derive(Default)]
pub struct Fields {
    sealed: BTreeMap<String, SecretBytes>,
    agent: BTreeMap<String, String>,
}

/// One field's value, as a rule reads it.
pub enum FieldValue<'a> {
    /// A sealed value.
    Sealed(&'a SecretBytes),
    /// An `agent` value: not secret.
    Agent(&'a str),
}

impl fmt::Debug for FieldValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FieldValue::Sealed(_) => f.write_str("FieldValue::Sealed(..)"),
            FieldValue::Agent(_) => f.write_str("FieldValue::Agent(..)"),
        }
    }
}

impl Fields {
    /// No field.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a sealed value. A bad name or one already present is
    /// [`Code::SecretFormatUnsupported`] (with `meta.field`).
    pub fn insert_sealed(&mut self, name: &str, value: SecretBytes) -> Result<(), Refusal> {
        self.claim(name)?;
        self.sealed.insert(name.to_owned(), value);
        Ok(())
    }

    /// Adds an `agent` value. Same refusals as [`Fields::insert_sealed`].
    pub fn insert_agent(&mut self, name: &str, value: String) -> Result<(), Refusal> {
        self.claim(name)?;
        self.agent.insert(name.to_owned(), value);
        Ok(())
    }

    /// The sealed value called `name`.
    #[must_use]
    pub fn sealed(&self, name: &str) -> Option<&SecretBytes> {
        self.sealed.get(name)
    }

    /// The `agent` value called `name`.
    #[must_use]
    pub fn agent(&self, name: &str) -> Option<&str> {
        self.agent.get(name).map(String::as_str)
    }

    /// The field called `name`, sealed or `agent`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<FieldValue<'_>> {
        self.sealed(name)
            .map(FieldValue::Sealed)
            .or_else(|| self.agent(name).map(FieldValue::Agent))
    }

    /// Every sealed value, by name.
    pub fn sealed_values(&self) -> impl Iterator<Item = (&str, &SecretBytes)> {
        self.sealed
            .iter()
            .map(|(name, value)| (name.as_str(), value))
    }

    /// The names of the `agent` fields.
    pub fn agent_names(&self) -> impl Iterator<Item = &str> {
        self.agent.keys().map(String::as_str)
    }

    fn claim(&self, name: &str) -> Result<(), Refusal> {
        // A bad name is not echoed: it is not known to be a name.
        if !is_name(name) {
            return Err(Code::SecretFormatUnsupported.into());
        }
        if self.sealed.contains_key(name) || self.agent.contains_key(name) {
            return Err(Refusal::from(Code::SecretFormatUnsupported).with_meta("field", name));
        }
        Ok(())
    }
}

impl fmt::Debug for Fields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fields")
            .field("sealed", &self.sealed.keys().collect::<Vec<_>>())
            .field("agent", &self.agent.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// A field or variable name: `[A-Za-z_][A-Za-z0-9_]*`, at most [`MAX_NAME`] bytes.
#[must_use]
pub fn is_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
    first_ok && name.len() <= MAX_NAME && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
