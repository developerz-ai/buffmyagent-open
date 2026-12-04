//! [`InjectRule`]: where one sealed value goes, as the sealed item says.

use bma_types::Code;
use serde::Deserialize;

use super::fields::is_name;
use super::position::Position;
use super::template::Template;
use crate::totp::{Algorithm, Params};

/// One inject rule of a sealed item. Field names (`username`, `password`, `seed`, ...) name a
/// field of the item; `template` is literal text with `{{name}}` references to sealed fields,
/// `agent` fields and TOTP variables.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InjectRule {
    /// A request header. `name` is `[A-Za-z0-9-]{1,64}`, compared without case, and never a
    /// header the caller may not set (`host`, `cookie`, ...) except `authorization`.
    Header {
        /// The header.
        name: String,
        /// Its value.
        template: String,
    },
    /// `authorization: Basic base64(username:password)`. `username` names an `agent` or a
    /// sealed field and may not hold `:`; `password` names a sealed field.
    Basic {
        /// The user name's field.
        username: String,
        /// The password's field.
        password: String,
    },
    /// One query parameter, percent-encoded. `name` is RFC 3986 unreserved text, 1 to 64 bytes.
    /// The agent's own parameters of that name are replaced.
    Query {
        /// The parameter.
        name: String,
        /// Its value.
        template: String,
    },
    /// One path segment, percent-encoded (`/`, `?`, `#` and `%` included). `segment` is the
    /// 0-based index of a segment the agent's URL already has: `/bot{{token}}/send` is segment 0.
    /// A rendered `""`, `.` or `..` is refused.
    Path {
        /// The segment's index.
        segment: u16,
        /// Its value.
        template: String,
    },
    /// One string of the JSON body the agent sent, at an RFC 6901 pointer (not the root). The
    /// pointer must exist, or its parent must be an object that receives the member.
    JsonBody {
        /// The pointer.
        pointer: String,
        /// The string.
        template: String,
    },
    /// One field of the `application/x-www-form-urlencoded` body the agent sent. `name` as for
    /// `query`.
    FormBody {
        /// The field.
        name: String,
        /// Its value.
        template: String,
    },
    /// A database login (slice 10): three field names, resolved by [`super::InjectPlan`] and
    /// used by the SQL kind. `password` names a sealed field.
    SqlLogin {
        /// The user name's field.
        username: String,
        /// The password's field.
        password: String,
        /// The database name's field.
        database: String,
    },
    /// AWS SigV4 (slice 05). Key fields name fields (`secret_access_key` a sealed one);
    /// `region` and `service` are literal. The caller signs after [`super::InjectPlan::apply`].
    Sigv4 {
        /// The access key id's field.
        access_key_id: String,
        /// The secret access key's field.
        secret_access_key: String,
        /// The session token's field, if any.
        #[serde(default)]
        session_token: Option<String>,
        /// The region, `[a-z0-9-]{1,32}`.
        region: String,
        /// The service, `[a-z0-9-]{1,32}`.
        service: String,
    },
    /// An RFC 6238 code computed for this call from the sealed `seed` field, readable by other
    /// rules' templates as `{{<into>}}`.
    Totp {
        /// The seed's field (base32).
        seed: String,
        /// The template variable, `code` by default.
        #[serde(default = "default_into")]
        into: String,
        /// 6, 7 or 8.
        #[serde(default = "default_digits")]
        digits: u8,
        /// Seconds, 30 by default.
        #[serde(default = "default_period")]
        period: u32,
        /// SHA1 by default.
        #[serde(default)]
        algorithm: Algorithm,
    },
}

fn default_into() -> String {
    "code".to_owned()
}
fn default_digits() -> u8 {
    6
}
fn default_period() -> u32 {
    30
}

/// Header names SigV4 writes.
pub const SIGV4_HEADERS: [&str; 4] = [
    "authorization",
    "x-amz-date",
    "x-amz-content-sha256",
    "x-amz-security-token",
];

/// The headers `rules` write, lowercase, sorted, without repeats: known from the rules alone, so
/// the canonical request can leave them out before any field is read.
#[must_use]
pub fn reserved_headers(rules: &[InjectRule]) -> Vec<String> {
    let mut names: Vec<String> = rules
        .iter()
        .flat_map(InjectRule::positions)
        .filter_map(|position| match position {
            Position::Header(name) => Some(name),
            _ => None,
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

impl InjectRule {
    /// What the rule needs of a capability set's `injection_kinds` (104/23): the injection kind
    /// that writes the same place (`header`, `basic`, `query`, `aws_sigv4`), or the rule's own
    /// kind where no single injection does. A set that lists its kinds (the extension's) admits
    /// the first four and refuses `path`, `json_body`, `form_body`, `totp` and `sql_login`.
    #[must_use]
    pub const fn capability(&self) -> &'static str {
        match self {
            InjectRule::Header { .. } => "header",
            InjectRule::Basic { .. } => "basic",
            InjectRule::Query { .. } => "query",
            InjectRule::Sigv4 { .. } => "aws_sigv4",
            InjectRule::Path { .. } => "path",
            InjectRule::JsonBody { .. } => "json_body",
            InjectRule::FormBody { .. } => "form_body",
            InjectRule::SqlLogin { .. } => "sql_login",
            InjectRule::Totp { .. } => "totp",
        }
    }

    /// Checks the rule's shape: names, pointer, literals, TOTP parameters, template syntax.
    /// A bad rule is [`Code::SecretFormatUnsupported`].
    pub fn check(&self) -> Result<(), Code> {
        let ok = match self {
            InjectRule::Header { name, .. } => header_name_ok(name),
            InjectRule::Query { name, .. } | InjectRule::FormBody { name, .. } => unreserved(name),
            InjectRule::Path { .. } => true,
            InjectRule::JsonBody { pointer, .. } => pointer_ok(pointer),
            InjectRule::Basic { username, password } => is_name(username) && is_name(password),
            InjectRule::SqlLogin {
                username,
                password,
                database,
            } => is_name(username) && is_name(password) && is_name(database),
            InjectRule::Sigv4 {
                access_key_id,
                secret_access_key,
                session_token,
                region,
                service,
            } => {
                is_name(access_key_id)
                    && is_name(secret_access_key)
                    && session_token.as_deref().is_none_or(is_name)
                    && aws_word(region)
                    && aws_word(service)
            }
            InjectRule::Totp { seed, into, .. } => {
                is_name(seed)
                    && is_name(into)
                    && self.totp_params().is_some_and(|p| p.check().is_ok())
            }
        };
        if !ok {
            return Err(Code::SecretFormatUnsupported);
        }
        if let Some(template) = self.template() {
            Template::parse(template)?;
        }
        Ok(())
    }

    /// The rule's template, for the kinds that have one.
    #[must_use]
    pub fn template(&self) -> Option<&str> {
        match self {
            InjectRule::Header { template, .. }
            | InjectRule::Query { template, .. }
            | InjectRule::Path { template, .. }
            | InjectRule::JsonBody { template, .. }
            | InjectRule::FormBody { template, .. } => Some(template),
            _ => None,
        }
    }

    /// The positions the rule fills. A `totp` rule fills none: it feeds a variable.
    #[must_use]
    pub fn positions(&self) -> Vec<Position> {
        match self {
            InjectRule::Header { name, .. } => vec![Position::Header(name.to_ascii_lowercase())],
            InjectRule::Basic { .. } => vec![Position::Header("authorization".into())],
            InjectRule::Query { name, .. } => vec![Position::Query(name.clone())],
            InjectRule::Path { segment, .. } => vec![Position::Path(*segment)],
            InjectRule::JsonBody { pointer, .. } => vec![Position::Json(pointer.clone())],
            InjectRule::FormBody { name, .. } => vec![Position::Form(name.clone())],
            InjectRule::SqlLogin { .. } => vec![Position::SqlLogin],
            InjectRule::Sigv4 { .. } => SIGV4_HEADERS
                .iter()
                .map(|name| Position::Header((*name).to_owned()))
                .collect(),
            InjectRule::Totp { .. } => Vec::new(),
        }
    }

    /// The TOTP parameters of a `totp` rule.
    #[must_use]
    pub fn totp_params(&self) -> Option<Params> {
        match self {
            InjectRule::Totp {
                digits,
                period,
                algorithm,
                ..
            } => Some(Params {
                digits: *digits,
                period: *period,
                algorithm: *algorithm,
            }),
            _ => None,
        }
    }
}

fn header_name_ok(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (1..=64).contains(&name.len())
        && lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && (lower == "authorization" || !crate::headers::is_denied(&lower))
}

/// RFC 3986 unreserved text, 1 to 64 bytes: needs no encoding, so it compares as sent.
pub(crate) fn unreserved(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

fn aws_word(word: &str) -> bool {
    (1..=32).contains(&word.len())
        && word
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// RFC 6901, not the root, at most 256 bytes, and `~` only as `~0` or `~1`.
fn pointer_ok(pointer: &str) -> bool {
    if !pointer.starts_with('/') || pointer.len() > 256 {
        return false;
    }
    let bytes = pointer.as_bytes();
    bytes
        .iter()
        .enumerate()
        .all(|(at, b)| *b != b'~' || matches!(bytes.get(at + 1), Some(b'0' | b'1')))
}
