//! The canonical request: the object an approval binds to. Server, sidecar, helper, iOS,
//! Android and web produce identical bytes for it; `vectors/canonical-request.json` and, for
//! `secrets`, `vectors/canonical-secrets.json` are the contract.

use crate::fault::Fault;
use crate::hash::RequestHash;
use crate::jcs::{Json, canonicalize};
use crate::json_text::read_raw;
use crate::raw::{first_lone_surrogate, lossy};
use crate::rules::validate_json;
use crate::secrets::{SECRETS, SecretUse, read_secrets};

/// What an approval binds to. Build one with [`crate::http_request`], [`crate::sql_request`] or
/// [`crate::mcp_request`], or read one with [`CanonicalRequest::from_json_text`]; either way it
/// has passed every field rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalRequest {
    /// Always `1`.
    pub v: u8,
    /// Lowercase UUID of the org row, never the slug.
    pub org: String,
    /// Lowercase UUID of the project row, never the slug.
    pub project: String,
    /// Lowercase UUID of the connection, or `builtin:<name>` for the product's own resources.
    pub connection: String,
    /// An HTTP method, or `SQL`, or `MCP`.
    pub method: String,
    /// The normalized URL, in its one canonical spelling.
    pub url: String,
    /// SHA-256 of the canonical headers, 64 lowercase hex.
    pub headers_sha256: String,
    /// SHA-256 of the body, 64 lowercase hex.
    pub body_sha256: String,
    /// `user:<uuid>` or `agent:<uuid>`.
    pub actor: String,
    /// Lowercase UUID of the run, `None` when there is none.
    pub run: Option<String>,
    /// 22 characters of base64url with no padding: 16 random bytes.
    pub nonce: String,
    /// Unix seconds.
    pub exp: u64,
    /// Every secret the call uses, sorted by what it is used as. Empty is no member at all, so a
    /// call without a secret has its twelve fields and nothing more.
    pub secrets: Vec<SecretUse>,
}

impl CanonicalRequest {
    /// The request as a JSON object, keys in contract order.
    #[must_use]
    pub fn to_json(&self) -> Json {
        let text = |value: &str| Json::String(value.to_owned());
        // `exp` above 2^53 is refused by the rules before it could lose precision here.
        #[allow(clippy::cast_precision_loss)]
        let exp = self.exp as f64;
        let mut members = vec![
            ("v".to_owned(), Json::Number(f64::from(self.v))),
            ("org".to_owned(), text(&self.org)),
            ("project".to_owned(), text(&self.project)),
            ("connection".to_owned(), text(&self.connection)),
            ("method".to_owned(), text(&self.method)),
            ("url".to_owned(), text(&self.url)),
            ("headers_sha256".to_owned(), text(&self.headers_sha256)),
            ("body_sha256".to_owned(), text(&self.body_sha256)),
            ("actor".to_owned(), text(&self.actor)),
            (
                "run".to_owned(),
                self.run.as_deref().map_or(Json::Null, text),
            ),
            ("nonce".to_owned(), text(&self.nonce)),
            ("exp".to_owned(), Json::Number(exp)),
        ];
        if !self.secrets.is_empty() {
            let secrets = self.secrets.iter().map(SecretUse::to_json).collect();
            members.push((SECRETS.to_owned(), Json::Array(secrets)));
        }
        Json::Object(members)
    }

    /// Checks every field rule, in the reference's order.
    ///
    /// # Errors
    ///
    /// The first field that breaks a rule. Nothing is repaired.
    pub fn validate(&self) -> Result<(), Fault> {
        if self.exp > crate::rules::MAX_EXP {
            return Err(Fault::new("exp", "not an integer of Unix seconds above 0"));
        }
        let mut versions = self.secrets.iter().flat_map(SecretUse::versions);
        if versions.any(|version| version > crate::rules::MAX_EXP) {
            return Err(Fault::new(SECRETS, "a version is not an integer above 0"));
        }
        validate_json(&self.to_json())
    }

    /// Reads a request as a verifier receives it: strict JSON text (no duplicate key, nothing
    /// after the value), then every field rule.
    ///
    /// # Errors
    ///
    /// The text is not JSON, or a field breaks a rule.
    pub fn from_json_text(text: &str) -> Result<Self, Fault> {
        // A lone surrogate can only sit in a string, and every string but a plain value in
        // `secrets` is held to an ASCII rule, so the lossy form is refused by the same rule the
        // reference reports. What is left once the rules pass is in `secrets`.
        let raw = read_raw(text, "request")?;
        let json = lossy(&raw);
        validate_json(&json)?;
        if first_lone_surrogate(&raw, "request").is_some() {
            return Err(Fault::new(SECRETS, "lone surrogate"));
        }
        Self::from_valid_json(&json).ok_or_else(|| Fault::new("request", "not an object"))
    }

    fn from_valid_json(json: &Json) -> Option<Self> {
        let Json::Object(members) = json else {
            return None;
        };
        let get = |key: &str| {
            members
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value)
        };
        let text = |key: &str| match get(key) {
            Some(Json::String(value)) => Some(value.clone()),
            _ => None,
        };
        let number = |key: &str| match get(key) {
            Some(Json::Number(value)) => Some(*value),
            _ => None,
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let exp = number("exp")? as u64;
        Some(Self {
            v: 1,
            org: text("org")?,
            project: text("project")?,
            connection: text("connection")?,
            method: text("method")?,
            url: text("url")?,
            headers_sha256: text("headers_sha256")?,
            body_sha256: text("body_sha256")?,
            actor: text("actor")?,
            run: text("run"),
            nonce: text("nonce")?,
            exp,
            secrets: get(SECRETS).map_or(Some(Vec::new()), read_secrets)?,
        })
    }

    /// The canonical text: RFC 8785 of the validated object.
    ///
    /// # Errors
    ///
    /// As [`CanonicalRequest::validate`].
    pub fn canonical_text(&self) -> Result<String, Fault> {
        self.validate()?;
        canonicalize(&self.to_json(), "request")
    }

    /// The canonical bytes, UTF-8: what a device signs.
    ///
    /// # Errors
    ///
    /// As [`CanonicalRequest::validate`].
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Fault> {
        self.canonical_text().map(String::into_bytes)
    }

    /// The request hash: SHA-256 of the canonical bytes.
    ///
    /// # Errors
    ///
    /// As [`CanonicalRequest::validate`].
    pub fn hash(&self) -> Result<RequestHash, Fault> {
        self.canonical_bytes().map(|bytes| RequestHash::of(&bytes))
    }
}
