//! `secrets`, the one member of a canonical request that may be absent: every secret the call
//! uses, by item and version, with what each is used as. An approval binds to them, so it
//! releases the call through the secret it was given for. A call that uses none has no member.
//!
//! Through a sealed credential form the entry also shows the plain values of the connection the
//! call uses (`fields`): the form's rules write them into the call after the request is built, so
//! nothing else in the request shows them. An approver reads all of it as text, not behind a
//! digest.

use std::collections::BTreeMap;

use crate::jcs::Json;
use crate::unseen::is_unseen;

mod rule;

pub(crate) use rule::secrets_rule;

/// The key of the member.
pub(crate) const SECRETS: &str = "secrets";
/// The most secrets of one call: a connection's, its proxy's login, and 64 variables.
pub const MAX_SECRETS: usize = 66;
/// The most fields of one form.
pub const MAX_FIELDS: usize = 20;
/// The longest field name, in bytes.
pub const MAX_FIELD_NAME: usize = 32;
/// The longest plain value, in bytes of UTF-8.
pub const MAX_FIELD_VALUE: usize = 4096;

/// What a call uses a secret as. The order of the variants is the order of the entries.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecretRole {
    /// `connection`: the connection's own credential.
    Connection,
    /// `env:<NAME>`: a variable of a local server's environment.
    Env(String),
    /// `proxy`: the login of the proxy the call goes through.
    Proxy,
}

impl SecretRole {
    fn text(&self) -> String {
        match self {
            Self::Connection => "connection".to_owned(),
            Self::Env(name) => format!("env:{name}"),
            Self::Proxy => "proxy".to_owned(),
        }
    }

    fn read(text: &str) -> Option<Self> {
        match text {
            "connection" => Some(Self::Connection),
            "proxy" => Some(Self::Proxy),
            _ => {
                let name = text.strip_prefix("env:")?;
                let first = name.bytes().next()?;
                let known = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
                let valid = name.len() <= 64 && !first.is_ascii_digit() && name.bytes().all(known);
                valid.then(|| Self::Env(name.to_owned()))
            }
        }
    }
}

/// One version of one sealed item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemVersion {
    /// Lowercase UUID of the item.
    pub item: String,
    /// Its version, from 1.
    pub version: u64,
}

/// One secret a call uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretUse {
    /// What the call uses it as. Each role once.
    pub role: SecretRole,
    /// The sealed item and its version. Another version may hold another value, and for a form
    /// other rules and other sealed fields.
    pub sealed: ItemVersion,
    /// For a reference into a password manager: the item whose token fetches the value.
    pub adapter: Option<ItemVersion>,
    /// For an upstream sign-in: the name of its token set, `oauth-<40 hex>`. A refresh keeps it,
    /// another sign-in has another one. The set's own version, which each refresh raises, is not
    /// shown.
    pub token_set: Option<String>,
    /// For a sealed credential form: the plain values of the connection the call uses, by name:
    /// what a rule reads, and what the agent's `{{name}}` placeholders were filled with.
    pub fields: Option<BTreeMap<String, String>>,
}

impl SecretUse {
    /// `sealed` used as `role`, with nothing else to show.
    #[must_use]
    pub fn new(role: SecretRole, item: String, version: u64) -> Self {
        Self {
            role,
            sealed: ItemVersion { item, version },
            adapter: None,
            token_set: None,
            fields: None,
        }
    }
}

/// A form field's name: `[a-z][a-z0-9_]{0,31}`.
#[must_use]
pub fn is_field_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && name.len() <= MAX_FIELD_NAME
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A plain value: at most [`MAX_FIELD_VALUE`] bytes, each character of which shows
/// ([`is_unseen`]). A control character ends or splits a value where it lands (a database
/// login, a header), and any unseen one shows an approver something other than what is sent.
#[must_use]
pub fn is_field_value(value: &str) -> bool {
    value.len() <= MAX_FIELD_VALUE && !value.chars().any(is_unseen)
}

fn get<'a>(members: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    members
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn text(value: &str) -> Json {
    Json::String(value.to_owned())
}

/// `item` and `version`. A version above 2^53 is refused before it could lose precision here
/// (`CanonicalRequest::validate`).
#[allow(clippy::cast_precision_loss)]
fn sealed_members(sealed: &ItemVersion) -> [(String, Json); 2] {
    [
        ("item".to_owned(), text(&sealed.item)),
        ("version".to_owned(), Json::Number(sealed.version as f64)),
    ]
}

fn read_sealed(members: &[(String, Json)]) -> Option<ItemVersion> {
    let (Json::String(item), Json::Number(version)) =
        (get(members, "item")?, get(members, "version")?)
    else {
        return None;
    };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let version = *version as u64;
    Some(ItemVersion {
        item: item.clone(),
        version,
    })
}

impl SecretUse {
    /// The versions it states: its own and its adapter's.
    pub(crate) fn versions(&self) -> impl Iterator<Item = u64> {
        let adapter = self.adapter.as_ref().map(|adapter| adapter.version);
        std::iter::once(self.sealed.version).chain(adapter)
    }

    pub(crate) fn to_json(&self) -> Json {
        let mut members = vec![("use".to_owned(), text(&self.role.text()))];
        members.extend(sealed_members(&self.sealed));
        if let Some(adapter) = &self.adapter {
            let adapter = Json::Object(sealed_members(adapter).into());
            members.push(("adapter".to_owned(), adapter));
        }
        if let Some(set) = &self.token_set {
            members.push(("token_set".to_owned(), text(set)));
        }
        if let Some(fields) = &self.fields {
            let fields = fields
                .iter()
                .map(|(name, value)| (name.clone(), text(value)));
            members.push(("fields".to_owned(), Json::Object(fields.collect())));
        }
        Json::Object(members)
    }

    /// Reads an entry that passed [`secrets_rule`].
    fn from_json(entry: &Json) -> Option<Self> {
        let Json::Object(members) = entry else {
            return None;
        };
        let string = |key: &str| match get(members, key) {
            Some(Json::String(value)) => Some(value.clone()),
            _ => None,
        };
        let adapter = match get(members, "adapter") {
            Some(Json::Object(inner)) => Some(read_sealed(inner)?),
            _ => None,
        };
        let field = |(name, value): &(String, Json)| match value {
            Json::String(text) => Some((name.clone(), text.clone())),
            _ => None,
        };
        let fields = match get(members, "fields") {
            Some(Json::Object(fields)) => Some(fields.iter().map(field).collect::<Option<_>>()?),
            _ => None,
        };
        Some(Self {
            role: SecretRole::read(&string("use")?)?,
            sealed: read_sealed(members)?,
            adapter,
            token_set: string("token_set"),
            fields,
        })
    }
}

/// Reads a member that passed [`secrets_rule`].
pub(crate) fn read_secrets(secrets: &Json) -> Option<Vec<SecretUse>> {
    let Json::Array(entries) = secrets else {
        return None;
    };
    entries.iter().map(SecretUse::from_json).collect()
}
