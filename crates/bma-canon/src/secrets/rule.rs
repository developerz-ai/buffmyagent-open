//! The rules of the `secrets` member, over the parsed JSON value.

use super::{MAX_FIELDS, MAX_SECRETS, SecretRole, get, is_field_name, is_field_value};
use crate::jcs::Json;
use crate::rules::{is_exp, is_uuid};

/// `oauth-` and 40 lowercase hex.
fn is_token_set(name: &str) -> bool {
    name.strip_prefix("oauth-").is_some_and(|hex| {
        hex.len() == 40 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// The phrase the `item` and `version` of `members` break, or `None`.
fn sealed_rule(members: &[(String, Json)]) -> Option<&'static str> {
    if !matches!(get(members, "item"), Some(Json::String(text)) if is_uuid(text)) {
        return Some("an item is not a lowercase UUID");
    }
    if !get(members, "version").is_some_and(is_exp) {
        return Some("a version is not an integer above 0");
    }
    None
}

fn fields_rule(fields: &Json) -> Option<&'static str> {
    let Json::Object(members) = fields else {
        return Some("fields is not an object");
    };
    if members.len() > MAX_FIELDS {
        return Some("more than 20 fields");
    }
    members.iter().find_map(|(name, value)| match value {
        _ if !is_field_name(name) => Some("a field name is not [a-z][a-z0-9_]{0,31}"),
        Json::String(text) if is_field_value(text) => None,
        _ => Some("a field value is not text of at most 4096 bytes that shows every character"),
    })
}

/// The role of one entry, or the phrase it breaks.
fn entry_rule(entry: &Json) -> Result<SecretRole, &'static str> {
    const KNOWN: [&str; 6] = ["adapter", "fields", "item", "token_set", "use", "version"];
    let Json::Object(members) = entry else {
        return Err("a secret is not an object");
    };
    if members
        .iter()
        .any(|(name, _)| !KNOWN.contains(&name.as_str()))
    {
        return Err("a secret has an unknown key");
    }
    let role = match get(members, "use") {
        Some(Json::String(text)) => SecretRole::read(text),
        _ => None,
    };
    let role = role.ok_or("a use is not connection, proxy or env:<NAME>")?;
    if let Some(phrase) = sealed_rule(members) {
        return Err(phrase);
    }
    if let Some(adapter) = get(members, "adapter") {
        match adapter {
            Json::Object(inner) if inner.len() == 2 => {
                if let Some(phrase) = sealed_rule(inner) {
                    return Err(phrase);
                }
            }
            _ => return Err("an adapter is not an object of item and version"),
        }
    }
    let connection = role == SecretRole::Connection;
    if let Some(set) = get(members, "token_set") {
        let named = matches!(set, Json::String(name) if is_token_set(name));
        if !named || !connection {
            return Err("a token set is not oauth-<40 hex> of a connection");
        }
    }
    if let Some(fields) = get(members, "fields") {
        if !connection {
            return Err("fields are not of a connection");
        }
        if let Some(phrase) = fields_rule(fields) {
            return Err(phrase);
        }
    }
    Ok(role)
}

/// The phrase `secrets` breaks, or `None`.
pub(crate) fn secrets_rule(secrets: &Json) -> Option<&'static str> {
    let Json::Array(entries) = secrets else {
        return Some("not an array of 1 to 66 secrets");
    };
    if !(1..=MAX_SECRETS).contains(&entries.len()) {
        return Some("not an array of 1 to 66 secrets");
    }
    let mut last: Option<String> = None;
    for entry in entries {
        let role = match entry_rule(entry) {
            Ok(role) => role.text(),
            Err(phrase) => return Some(phrase),
        };
        if last.is_some_and(|last| last >= role) {
            return Some("the secrets are not sorted by use, each once");
        }
        last = Some(role);
    }
    None
}
