//! [`FieldType`]: the types of a credential form's fields, by the form schema's own names
//! (`form_version: 1`), and which of them always hold a secret.

/// A field's type, as the form schema names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)] // The form schema's own names.
pub enum FieldType {
    Text,
    Email,
    Username,
    Url,
    Host,
    Port,
    Number,
    Select,
    Switch,
    Date,
    Password,
    Token,
    MultilineSecret,
    KeyFile,
    TotpSeed,
}

impl FieldType {
    /// Every type and its name.
    pub const ALL: [(Self, &'static str); 15] = [
        (Self::Text, "text"),
        (Self::Email, "email"),
        (Self::Username, "username"),
        (Self::Url, "url"),
        (Self::Host, "host"),
        (Self::Port, "port"),
        (Self::Number, "number"),
        (Self::Select, "select"),
        (Self::Switch, "switch"),
        (Self::Date, "date"),
        (Self::Password, "password"),
        (Self::Token, "token"),
        (Self::MultilineSecret, "multiline_secret"),
        (Self::KeyFile, "key_file"),
        (Self::TotpSeed, "totp_seed"),
    ];

    /// The schema's name of the type.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        let found = Self::ALL.iter().find(|(kind, _)| *kind == self);
        found.map_or("text", |(_, name)| name)
    }

    /// The type of a schema name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        let found = Self::ALL.iter().find(|(_, known)| *known == name);
        found.map(|(kind, _)| *kind)
    }

    /// A type that holds a secret: always sealed.
    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(
            self,
            Self::Password | Self::Token | Self::MultilineSecret | Self::KeyFile | Self::TotpSeed
        )
    }

    /// A type whose value a person picks from what the page offers and does not type: it holds
    /// no secret, whatever the field is called. A `number` is typed: a PIN is one.
    #[must_use]
    pub const fn is_picked(self) -> bool {
        matches!(self, Self::Select | Self::Switch | Self::Date)
    }

    /// A type whose value may span lines.
    #[must_use]
    pub const fn is_multiline(self) -> bool {
        matches!(self, Self::MultilineSecret | Self::KeyFile)
    }
}
