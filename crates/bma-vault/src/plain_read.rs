//! `ItemPlain` from its JCS text: strict, borrowing the parsed tree and scrubbing it whatever
//! happens, so no copy of the value outlives the read.

use std::str::FromStr;

use bma_canon::{Json, parse_json_text};
use bma_types::{BasicKey, Code, ItemId};

use crate::b64;
use crate::format::MAX_INTEGER;
use crate::plain::{
    Content, ExternalRef, ExternalSource, Injection, ItemBinding, ItemPlain, SecretValue,
};
use crate::plain_json::{encode, scrub};
#[cfg(all(target_arch = "wasm32", feature = "bindings"))]
use crate::plain_rules as rules;

/// The members named by `keys`, then `optional`, of an object, refusing a missing required one
/// or a member of another name. Reads borrow the tree, which the caller scrubs whatever happens.
fn members<'a>(json: &'a Json, keys: &[&str], optional: &[&str]) -> Option<Vec<Option<&'a Json>>> {
    let Json::Object(found) = json else {
        return None;
    };
    let known = |name: &String| keys.iter().chain(optional).any(|key| key == name);
    if !found.iter().all(|(name, _)| known(name)) {
        return None;
    }
    let taken: Vec<_> = keys
        .iter()
        .chain(optional)
        .map(|key| {
            found
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value)
        })
        .collect();
    taken
        .iter()
        .take(keys.len())
        .all(Option::is_some)
        .then_some(taken)
}

fn string(json: Option<&Json>) -> Option<String> {
    match json {
        Some(Json::String(text)) => Some(text.clone()),
        _ => None,
    }
}

fn number(json: Option<&Json>, max: u64) -> Option<u64> {
    match json {
        #[allow(clippy::cast_precision_loss)] // max is at most 2^53 - 1.
        Some(Json::Number(value))
            if value.fract() == 0.0 && *value >= 0.0 && *value <= max as f64 =>
        {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // Checked above.
            Some(*value as u64)
        }
        _ => None,
    }
}

fn strings(json: Option<&Json>) -> Option<Vec<String>> {
    match json {
        Some(Json::Array(items)) => items.iter().map(|item| string(Some(item))).collect(),
        _ => None,
    }
}

fn read_binding(json: &Json) -> Option<ItemBinding> {
    let m = members(json, &["allow_private", "hosts", "ports"], &["database"])?;
    let allow_private = match m[0] {
        Some(Json::Bool(value)) => *value,
        _ => return None,
    };
    let ports = match m[2] {
        Some(Json::Array(items)) => items
            .iter()
            .map(|item| {
                number(Some(item), u64::from(u16::MAX)).and_then(|port| u16::try_from(port).ok())
            })
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    let database = match m[3] {
        None => None,
        some => Some(string(some)?),
    };
    Some(ItemBinding {
        hosts: strings(m[1])?,
        ports,
        allow_private,
        database,
    })
}

fn read_inject(json: &Json) -> Option<Injection> {
    let kind = string(
        members(
            json,
            &["kind"],
            &["key", "name", "prefix", "region", "service", "username"],
        )?[0],
    )?;
    let fields: &[&str] = match kind.as_str() {
        "basic" | "proxy_basic" | "socks5_userpass" => &["username"],
        "basic_pair" => &["key"],
        "header" => &["name", "prefix"],
        "query" | "env" => &["name"],
        "aws_sigv4" => &["region", "service"],
        _ => &[],
    };
    let m = members(json, &[&["kind"], fields].concat(), &[])?;
    let field = |at: usize| string(m.get(at).copied().flatten());
    Some(match kind.as_str() {
        "bearer" => Injection::Bearer,
        "basic" => Injection::Basic {
            username: field(1)?,
        },
        "basic_pair" => Injection::BasicPair {
            key: [BasicKey::Username, BasicKey::Both]
                .into_iter()
                .find(|key| Some(key.as_str()) == field(1).as_deref())?,
        },
        "header" => Injection::Header {
            name: field(1)?,
            prefix: field(2)?,
        },
        "query" => Injection::Query { name: field(1)? },
        "aws_sigv4" => Injection::AwsSigv4 {
            region: field(1)?,
            service: field(2)?,
        },
        "sql_password" => Injection::SqlPassword,
        "oauth_access_token" => Injection::OauthAccessToken,
        "xoauth2" => Injection::Xoauth2,
        "env" => Injection::Env { name: field(1)? },
        "proxy_basic" => Injection::ProxyBasic {
            username: field(1)?,
        },
        "socks5_userpass" => Injection::Socks5Userpass {
            username: field(1)?,
        },
        _ => return None,
    })
}

fn read_external(json: &Json) -> Option<ExternalRef> {
    let m = members(json, &["adapter_item", "path", "source"], &[])?;
    let source = match string(m[2])?.as_str() {
        "op" => ExternalSource::Op,
        "bw" => ExternalSource::Bw,
        _ => return None,
    };
    Some(ExternalRef {
        source,
        path: string(m[1])?,
        adapter_item: ItemId::from_str(&string(m[0])?).ok()?,
    })
}

fn read(json: &Json) -> Option<ItemPlain> {
    let keys = [
        "binding",
        "created_at",
        "created_by",
        "inject",
        "kind",
        "tags",
    ];
    let m = members(json, &keys, &["external", "value"])?;
    let content = match (string(m[4])?.as_str(), m[6], m[7]) {
        ("value", None, Some(Json::String(encoded))) => {
            Content::Value(SecretValue::new(b64::decode(encoded)?).ok()?)
        }
        ("external", Some(external), None) => Content::External(read_external(external)?),
        _ => return None,
    };
    Some(ItemPlain {
        content,
        binding: read_binding(m[0]?)?,
        created_at: number(m[1], MAX_INTEGER)?,
        created_by: string(m[2])?,
        inject: read_inject(m[3]?)?,
        tags: strings(m[5])?,
    })
}

/// The plaintext of JCS bytes. Anything but the one canonical text of a valid plaintext is
/// refused: a reader never guesses.
pub(crate) fn decode(bytes: &[u8]) -> Result<ItemPlain, Code> {
    let text = std::str::from_utf8(bytes).map_err(|_| Code::SecretFormatUnsupported)?;
    let mut tree = parse_json_text(text, "item").map_err(|_| Code::SecretFormatUnsupported)?;
    let plain = read(&tree);
    scrub(&mut tree);
    let plain = plain.ok_or(Code::SecretFormatUnsupported)?;
    // One spelling: the bytes must be exactly what this plaintext encodes to, which also checks
    // every field rule.
    let again = encode(&plain).map_err(|_| Code::SecretFormatUnsupported)?;
    (again[..] == *bytes)
        .then_some(plain)
        .ok_or(Code::SecretFormatUnsupported)
}

/// An injection from its JSON text, `{"kind":"bearer"}` and the like: for the browser binding,
/// which builds a plaintext from form fields.
#[cfg(all(target_arch = "wasm32", feature = "bindings"))]
pub(crate) fn inject_from_text(text: &str) -> Result<Injection, Code> {
    let tree = parse_json_text(text, "inject").map_err(|_| Code::SecretValueInvalid)?;
    read_inject(&tree)
        .filter(rules::injection)
        .ok_or(Code::SecretValueInvalid)
}
