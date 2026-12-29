//! `ItemPlain`: what a sealed item holds. The binding, the injection and the tags are inside the
//! ciphertext on purpose: a changed connection row cannot retarget a secret.
//!
//! Wire form, the JCS of (keys sorted, `database`, `external` and `value` only when present):
//!
//! ```text
//! { "binding": { "allow_private": false, "database": "app", "hosts": ["api.example.com"], "ports": [443] },
//!   "created_at": 1893456000, "created_by": "<user uuid>",
//!   "external": { "adapter_item": "<item uuid>", "path": "vault/item/field", "source": "op" },
//!   "inject": { "kind": "header", "name": "x-api-key", "prefix": "" },
//!   "kind": "value" | "external", "tags": ["prod"], "value": "<base64url>" }
//! ```
//!
//! `inject.kind` is one of `bearer`, `basic` (`username`), `basic_pair` (`key`: `username` or
//! `both`), `header` (`name`, `prefix`), `query` (`name`), `aws_sigv4` (`region`, `service`), `sql_password`, `oauth_access_token`, `xoauth2`,
//! `env` (`name`): the same tag and fields as `bma_broker::Injection`, which `bma-resolve` builds
//! from it and validates.

use std::fmt;

use bma_types::{BasicKey, Code, ItemId};
use zeroize::Zeroizing;

/// A secret value: 4 bytes to 64 KiB, zeroized on drop. No `Debug`, `Clone` or `Display`.
pub struct SecretValue(Zeroizing<Vec<u8>>);

impl SecretValue {
    /// The shortest value: under 4 bytes a value cannot be told apart in a response, so the
    /// broker could not redact it.
    pub const MIN_LEN: usize = 4;
    /// The longest value.
    pub const MAX_LEN: usize = 64 * 1024;

    /// A value from its bytes.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` outside [`Self::MIN_LEN`] to [`Self::MAX_LEN`] bytes.
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Result<Self, Code> {
        (Self::MIN_LEN..=Self::MAX_LEN)
            .contains(&bytes.len())
            .then_some(Self(bytes))
            .ok_or(Code::SecretValueInvalid)
    }

    /// The bytes. The only reader: callers hand them to an injector and nowhere else.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, moved out without a copy.
    #[must_use]
    pub fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretValue([redacted; {} bytes])", self.0.len())
    }
}

/// The secret manager an external reference reads from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalSource {
    /// 1Password, `op://`.
    Op,
    /// Bitwarden Secrets Manager, `bw://`.
    Bw,
}

impl ExternalSource {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Op => "op",
            Self::Bw => "bw",
        }
    }
}

/// A reference into the user's own secret manager. `Debug` leaves out the path: the path of a
/// reference can itself be sensitive.
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalRef {
    /// Which manager.
    pub source: ExternalSource,
    /// The path after `op://` or `bw://`.
    pub path: String,
    /// The `bma` item that holds the token for the manager.
    pub adapter_item: ItemId,
}

impl fmt::Debug for ExternalRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalRef")
            .field("source", &self.source)
            .field("path", &"[path]")
            .field("adapter_item", &self.adapter_item)
            .finish()
    }
}

/// What the item holds.
pub enum Content {
    /// A secret held by us: `kind: value`.
    Value(SecretValue),
    /// A reference to the user's manager: `kind: external`.
    External(ExternalRef),
    /// The sealed fields of a credential form with their rules (the managed vault, 104/27). The
    /// private vault's item codec does not write it.
    Fields(crate::managed::fields::SealedFields),
}

/// Where the secret may go, as sealed. Host patterns are checked for their characters here and
/// normalized and matched by the broker (slice 104/03).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemBinding {
    /// Host patterns: `api.example.com` or `*.example.com`.
    pub hosts: Vec<String>,
    /// Ports. HTTP defaults to `[443]`.
    pub ports: Vec<u16>,
    /// Read only by the dial (slice 104/04).
    pub allow_private: bool,
    /// For SQL: the database. With one host and one port.
    pub database: Option<String>,
}

/// How the secret enters a request, as sealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Injection {
    /// `authorization: Bearer <value>`.
    Bearer,
    /// `authorization: Basic base64(username:value)`.
    Basic {
        /// The user name.
        username: String,
    },
    /// `authorization: Basic base64(value)`: the value is the whole `user:password`, because the
    /// user name is a key too, or the only one.
    BasicPair {
        /// Which half is the key.
        key: BasicKey,
    },
    /// `<name>: <prefix><value>`.
    Header {
        /// Lowercase header name.
        name: String,
        /// Text before the value.
        prefix: String,
    },
    /// `name=value` appended to the query.
    Query {
        /// The parameter name.
        name: String,
    },
    /// AWS Signature Version 4.
    AwsSigv4 {
        /// The region.
        region: String,
        /// The service.
        service: String,
    },
    /// A SQL connection password (slice 104/10).
    SqlPassword,
    /// An OAuth access token (slice 104/11).
    OauthAccessToken,
    /// SASL XOAUTH2.
    Xoauth2,
    /// An environment variable of a child process.
    Env {
        /// The variable name.
        name: String,
    },
    /// A proxy's login for HTTP `CONNECT` (slice 104/20).
    ProxyBasic {
        /// The account's user name.
        username: String,
    },
    /// A SOCKS5 proxy's username and password (slice 104/20).
    Socks5Userpass {
        /// The account's user name.
        username: String,
    },
    /// The item's own inject rules: the content is [`Content::Fields`] (the managed vault,
    /// 104/27). The private vault's item codec does not write it.
    Rules,
}

/// The plaintext of a sealed item.
pub struct ItemPlain {
    /// The value or the reference.
    pub content: Content,
    /// Where it may go.
    pub binding: ItemBinding,
    /// How it is attached.
    pub inject: Injection,
    /// `prod`, `payments`, `deploy` and free tags of `[a-z0-9-]{1,32}`, read by local gates.
    pub tags: Vec<String>,
    /// The user who wrote this version, a lowercase UUID, for display. The authority on who wrote
    /// a version is its writer signature (`version_sig`), not this field.
    pub created_by: String,
    /// When, in Unix seconds.
    pub created_at: u64,
}

impl fmt::Debug for ItemPlain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let content = match &self.content {
            Content::Value(_) => "value",
            Content::External(_) => "external",
            Content::Fields(_) => "fields",
        };
        f.debug_struct("ItemPlain")
            .field("kind", &content)
            .field("binding", &self.binding)
            .field("inject", &self.inject)
            .field("tags", &self.tags)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}
