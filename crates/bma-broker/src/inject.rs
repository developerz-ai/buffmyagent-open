//! [`Injection`]: how a secret enters a request. It is stored inside the sealed item, so the
//! cloud cannot change where a secret goes. Injection runs after the binding check, on every
//! hop, from the secret itself: a credential is never copied from a previous request.

#![allow(clippy::disallowed_methods)]

use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_types::{BasicKey, Code};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::forms::percent_encode;
use crate::redact::Forms;
use crate::secret::SecretBytes;
use crate::url::BoundUrl;

mod aws;

/// How a secret enters a request.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Injection {
    /// `authorization: Bearer <value>`.
    Bearer,
    /// `authorization: Basic base64(username:value)`.
    Basic {
        /// The user name, not secret.
        username: String,
    },
    /// `authorization: Basic base64(value)`: the value is the whole `user:password`.
    BasicPair {
        /// Which half is the key, so it is scrubbed alone as well.
        key: BasicKey,
    },
    /// `<name>: <prefix><value>`.
    Header {
        /// `^[a-z0-9-]{1,64}$`, never a header the caller may not set either (`host`,
        /// `cookie`, `connection`, `x-forwarded-*`, ...) except `authorization`. Checked by
        /// [`Injection::validate`].
        name: String,
        /// Written before the value.
        #[serde(default)]
        prefix: String,
    },
    /// Appends `name=value` to the query, percent-encoded.
    Query {
        /// The parameter name. The URL may not already carry it: not the caller's, and not a
        /// redirect's `Location` either (a server that echoes the parameter in a pagination link
        /// may be echoing the secret), so such a hop is refused, never followed.
        name: String,
    },
    /// AWS Signature Version 4. The value is JCS `{access_key_id, secret_access_key}`, with an
    /// optional `session_token`.
    AwsSigv4 {
        /// The AWS region.
        region: String,
        /// The AWS service.
        service: String,
    },
    /// `authorization: Bearer <value>` for an upstream OAuth access token (slice 11).
    OauthAccessToken,
    /// A database password (slice 10). Not an HTTP injection.
    SqlPassword,
    /// IMAP and SMTP `XOAUTH2` (`110/04`). Not an HTTP injection.
    Xoauth2,
    /// An environment variable of a helper's child process (`105/09`). Not an HTTP injection.
    Env {
        /// The variable's name.
        name: String,
    },
    /// A proxy's login, `Proxy-Authorization: Basic` in the `CONNECT` request only (104/20).
    ProxyBasic {
        /// The account's user name: `{user}` of a preset's template.
        username: String,
    },
    /// A SOCKS5 proxy's username and password, in its handshake only (104/20).
    Socks5Userpass {
        /// The account's user name: `{user}` of a preset's template.
        username: String,
    },
    /// The item is a sealed form (104/27): its own rules place its fields, through an
    /// [`InjectPlan`](crate::InjectPlan) on [`Call::plan`](crate::Call::plan). This type writes
    /// nothing for it.
    Rules,
}

/// The request being built, as the injection sees it.
pub struct Outgoing<'a> {
    /// The method.
    pub method: &'a Method,
    /// The URL the binding admitted.
    pub url: &'a BoundUrl,
    /// The request target. A `query` injection appends to it.
    pub target: Zeroizing<String>,
    /// Every header that will be sent, except `host`.
    pub headers: HeaderMap,
    /// The body.
    pub body: &'a [u8],
    /// Now, for signatures.
    pub time: SystemTime,
}

impl Injection {
    /// Refuses a `header` injection with a bad name ([`Code::SecretFormatUnsupported`]).
    pub fn validate(&self) -> Result<(), Code> {
        if let Injection::Header { name, .. } = self {
            let shape = (1..=64).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            // The caller's deny list (framing, routing, connection control, cookies), except
            // `authorization`, which is what most header injections write.
            let denied = name != "authorization" && crate::headers::is_denied(name);
            if !shape || denied {
                return Err(Code::SecretFormatUnsupported);
            }
        }
        if let Injection::ProxyBasic { username } | Injection::Socks5Userpass { username } = self
            && !crate::names::is_login_text(username)
        {
            return Err(Code::SecretFormatUnsupported);
        }
        Ok(())
    }

    /// The request headers this injection writes: a caller's copy is dropped.
    #[must_use]
    pub fn reserved_headers(&self) -> Vec<String> {
        match self {
            Injection::Bearer
            | Injection::Basic { .. }
            | Injection::BasicPair { .. }
            | Injection::OauthAccessToken => vec!["authorization".into()],
            Injection::Header { name, .. } => vec![name.clone()],
            Injection::AwsSigv4 { .. } => [
                "authorization",
                "x-amz-date",
                "x-amz-content-sha256",
                "x-amz-security-token",
            ]
            .map(String::from)
            .to_vec(),
            _ => Vec::new(),
        }
    }

    /// What the redactor looks for because of `secret`: the secret itself, what this injection writes
    /// around it (the `basic` pair), and the keys that stand inside it (the halves of a `basic_pair`,
    /// the AWS keys).
    pub(crate) fn forms<'a>(&self, secret: &'a SecretBytes) -> Result<Forms<'a>, Code> {
        let mut forms = Forms::default();
        match self {
            // The keys are the secrets here, and the pair is a text around them: a password that is
            // no key counts as little as any other text a rule writes.
            Injection::BasicPair { key } => {
                let pair = secret.expose();
                let keys = key.halves(pair).ok_or(Code::SecretValueInvalid)?;
                forms.keys = keys.iter().map(|key| owned(key)).collect();
                forms.around = vec![owned(pair)];
                return Ok(forms);
            }
            Injection::Basic { username } => {
                let mut pair = owned(format!("{username}:").as_bytes());
                pair.extend_from_slice(secret.expose());
                forms.around = vec![pair];
            }
            Injection::AwsSigv4 { .. } => {
                let value = aws_value(secret)?;
                let token = value.session_token.iter().filter(|token| !token.is_empty());
                let keys = [&value.secret_access_key].into_iter().chain(token);
                forms.keys = keys.map(|key| owned(key.as_bytes())).collect();
            }
            _ => {}
        }
        forms.secrets = vec![secret];
        Ok(forms)
    }

    /// Writes the secret into `request`. A value that cannot be a header is
    /// [`Code::SecretFormatUnsupported`]; a `query` name the URL already has is
    /// [`Code::HostUrlInvalid`].
    pub fn apply(&self, secret: &SecretBytes, request: &mut Outgoing<'_>) -> Result<(), Code> {
        self.validate()?;
        let value = secret.expose();
        match self {
            Injection::Bearer | Injection::OauthAccessToken => set(
                &mut request.headers,
                "authorization",
                &Zeroizing::new([b"Bearer ", value].concat()),
            ),
            Injection::Basic { username } => {
                let mut pair = Zeroizing::new(format!("{username}:").into_bytes());
                pair.extend_from_slice(value);
                set_basic(&mut request.headers, &pair)
            }
            Injection::BasicPair { key } => {
                key.halves(value).ok_or(Code::SecretValueInvalid)?;
                set_basic(&mut request.headers, value)
            }
            Injection::Header { name, prefix } => set(
                &mut request.headers,
                name,
                &Zeroizing::new([prefix.as_bytes(), value].concat()),
            ),
            Injection::Query { name } => {
                if request.url.query_names().any(|present| present == *name) {
                    return Err(Code::HostUrlInvalid);
                }
                let joiner = if request.target.contains('?') {
                    '&'
                } else {
                    '?'
                };
                let (name, value) = (
                    percent_encode(name.as_bytes(), true),
                    percent_encode(value, true),
                );
                let pair = [name.as_slice(), b"=", value.as_slice()].concat();
                let pair = Zeroizing::new(
                    String::from_utf8(pair).map_err(|_| Code::SecretFormatUnsupported)?,
                );
                request.target.push(joiner);
                request.target.push_str(&pair);
                Ok(())
            }
            Injection::AwsSigv4 { region, service } => {
                aws::sign(&aws_value(secret)?, region, service, request)
            }
            // Never written into a request: a proxy login goes to the proxy only.
            Injection::SqlPassword
            | Injection::Xoauth2
            | Injection::Env { .. }
            | Injection::ProxyBasic { .. }
            | Injection::Socks5Userpass { .. }
            | Injection::Rules => Err(Code::SecretFormatUnsupported),
        }
    }
}

fn owned(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(bytes.to_vec())
}

pub(crate) fn aws_value(secret: &SecretBytes) -> Result<aws::AwsValue, Code> {
    serde_json::from_slice(secret.expose()).map_err(|_| Code::SecretFormatUnsupported)
}

fn set_basic(headers: &mut HeaderMap, pair: &[u8]) -> Result<(), Code> {
    let encoded = Zeroizing::new(STANDARD.encode(pair));
    let value = Zeroizing::new(format!("Basic {}", *encoded));
    set(headers, "authorization", value.as_bytes())
}

/// Sets a header marked sensitive, so HTTP/2 never indexes it in its header table.
fn set(headers: &mut HeaderMap, name: &str, value: &[u8]) -> Result<(), Code> {
    let name =
        HeaderName::from_bytes(name.as_bytes()).map_err(|_| Code::SecretFormatUnsupported)?;
    let mut value = HeaderValue::from_bytes(value).map_err(|_| Code::SecretFormatUnsupported)?;
    value.set_sensitive(true);
    headers.insert(name, value);
    Ok(())
}
