//! The inject rules of a sealed credential form (plan 104 slice 27): where each field goes at
//! call time. They are sealed with the values and their SHA-256 is authenticated data of the
//! envelope, so neither the app nor an agent can change where a value goes without the values
//! being typed again.
//!
//! ```text
//! [ { "kind": "header", "name": "authorization", "template": "Bearer {{api_key}}" },
//!   { "kind": "basic", "password": "app_password", "username": "address" },
//!   { "kind": "query" | "form_body", "name": "…", "template": "…" },
//!   { "kind": "path", "segment": 0, "template": "bot{{bot_secret}}" },
//!   { "kind": "json_body", "pointer": "/auth/password", "template": "{{password}}" },
//!   { "kind": "sql_login", "database": "database", "password": "password", "username": "username" },
//!   { "kind": "sigv4", "access_key_id": "…", "region": "eu-west-1", "secret_access_key": "…",
//!     "service": "s3", "session_token": "…" (optional) },
//!   { "kind": "totp", "algorithm": "SHA1", "digits": 6, "into": "code", "period": 30, "seed": "otp_seed" } ]
//! ```
//!
//! This is the one spelling: every member written, `session_token` only when there is one. The
//! broker's `InjectRule` reads each rule's JCS as it is (`bma-resolve`, `convert::rules`), and
//! judges templates, header names and pointers by its own rules when an entry is sealed and
//! again when a call is made. This crate checks the shape only: it has no HTTP rules.

use bma_canon::Json;
use bma_types::Code;
use sha2::{Digest, Sha256};

use super::json::canonical;

/// The most rules of one item.
pub const MAX_RULES: usize = 32;
/// The longest template, in bytes: the broker's limit.
pub const MAX_TEMPLATE: usize = 1024;
/// The longest other text of a rule (a header name, a pointer, a region), in bytes.
pub const MAX_RULE_TEXT: usize = 256;

/// The HMAC hash of a `totp` rule, spelled as `otpauth://` URIs spell it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpAlgorithm {
    /// `SHA1`.
    Sha1,
    /// `SHA256`.
    Sha256,
    /// `SHA512`.
    Sha512,
}

impl TotpAlgorithm {
    const ALL: [(Self, &'static str); 3] = [
        (Self::Sha1, "SHA1"),
        (Self::Sha256, "SHA256"),
        (Self::Sha512, "SHA512"),
    ];

    pub(crate) fn as_str(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(algorithm, _)| *algorithm == self)
            .map_or("SHA1", |(_, name)| name)
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        let found = Self::ALL.iter().find(|(_, known)| *known == name);
        found.map(|(algorithm, _)| *algorithm)
    }
}

/// One inject rule, the mirror of the broker's `InjectRule`. Members named `username`,
/// `password`, `database`, `access_key_id`, `secret_access_key`, `session_token` and `seed` name
/// a field; `template` is literal text with `{{field}}` references.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)] // Each member is described in the module comment's shape.
pub enum InjectRule {
    Header {
        name: String,
        template: String,
    },
    Basic {
        username: String,
        password: String,
    },
    Query {
        name: String,
        template: String,
    },
    Path {
        segment: u16,
        template: String,
    },
    JsonBody {
        pointer: String,
        template: String,
    },
    FormBody {
        name: String,
        template: String,
    },
    SqlLogin {
        username: String,
        password: String,
        database: String,
    },
    Sigv4 {
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
        region: String,
        service: String,
    },
    Totp {
        seed: String,
        into: String,
        digits: u8,
        period: u32,
        algorithm: TotpAlgorithm,
    },
}

impl InjectRule {
    /// The rule's `kind`.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Header { .. } => "header",
            Self::Basic { .. } => "basic",
            Self::Query { .. } => "query",
            Self::Path { .. } => "path",
            Self::JsonBody { .. } => "json_body",
            Self::FormBody { .. } => "form_body",
            Self::SqlLogin { .. } => "sql_login",
            Self::Sigv4 { .. } => "sigv4",
            Self::Totp { .. } => "totp",
        }
    }
}

/// The rules of one item, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InjectRules(pub Vec<InjectRule>);

impl InjectRules {
    /// The JSON array.
    #[must_use]
    pub fn to_json(&self) -> Json {
        Json::Array(self.0.iter().map(InjectRule::to_json).collect())
    }

    /// Reads the array, strictly; at most [`MAX_RULES`] rules.
    #[must_use]
    pub fn from_json(json: &Json) -> Option<Self> {
        let Json::Array(items) = json else {
            return None;
        };
        if items.len() > MAX_RULES {
            return None;
        }
        let rules: Option<Vec<InjectRule>> = items.iter().map(InjectRule::from_json).collect();
        rules.map(Self)
    }

    /// SHA-256 of the JCS of the array: the envelope's `inject_sha256`.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for text JCS cannot write.
    pub fn sha256(&self) -> Result<[u8; 32], Code> {
        Ok(Sha256::digest(canonical(&self.to_json(), Code::SecretValueInvalid)?).into())
    }

    /// The JCS text of each rule, for a reader with rules of its own (the broker's).
    ///
    /// # Errors
    ///
    /// As [`Self::sha256`].
    pub fn texts(&self) -> Result<Vec<String>, Code> {
        let refused = Code::SecretValueInvalid;
        let text = |rule: &InjectRule| {
            canonical(&rule.to_json(), refused)
                .and_then(|bytes| String::from_utf8(bytes).map_err(|_| refused))
        };
        self.0.iter().map(text).collect()
    }
}

impl InjectRules {
    /// The rules of a JSON text, members in any order: for a page or a test that writes them.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for text that is not a rule list.
    pub fn from_text(text: &str) -> Result<Self, Code> {
        let refused = Code::SecretValueInvalid;
        let tree = super::json::parse(text.as_bytes(), refused)?;
        Self::from_json(&tree).ok_or(refused)
    }
}
