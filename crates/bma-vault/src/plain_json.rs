//! `ItemPlain` to its JCS text; `plain_read` reads it back. The text and every intermediate
//! string that held the value are zeroized; a field outside its rule is refused both ways.

use bma_canon::{Json, canonicalize_into};
use bma_types::Code;
use zeroize::{Zeroize, Zeroizing};

use crate::b64;
use crate::plain::{Content, Injection, ItemBinding, ItemPlain};
use crate::plain_rules as rules;

/// Room for the largest plaintext: the value's base64 plus every other field at its limit.
const PLAIN_CAPACITY: usize = 192 * 1024;

fn text(value: &str) -> Json {
    Json::String(value.to_owned())
}

#[allow(clippy::cast_precision_loss)] // Every integer here is at most 2^53 - 1, checked first.
fn integer(value: u64) -> Json {
    Json::Number(value as f64)
}

fn object(members: Vec<(&str, Json)>) -> Json {
    Json::Object(
        members
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

/// Zeroizes every string in a tree, before it is dropped.
pub(crate) fn scrub(json: &mut Json) {
    match json {
        Json::String(text) => text.zeroize(),
        Json::Array(items) => items.iter_mut().for_each(scrub),
        Json::Object(members) => members.iter_mut().for_each(|(key, value)| {
            key.zeroize();
            scrub(value);
        }),
        Json::Null | Json::Bool(_) | Json::Number(_) => {}
    }
}

fn binding_json(binding: &ItemBinding) -> Json {
    let mut members = vec![
        ("allow_private", Json::Bool(binding.allow_private)),
        (
            "hosts",
            Json::Array(binding.hosts.iter().map(|host| text(host)).collect()),
        ),
        (
            "ports",
            Json::Array(
                binding
                    .ports
                    .iter()
                    .map(|port| integer(u64::from(*port)))
                    .collect(),
            ),
        ),
    ];
    if let Some(database) = &binding.database {
        members.push(("database", text(database)));
    }
    object(members)
}

fn inject_json(inject: &Injection) -> Json {
    let (kind, extra): (&str, Vec<(&str, Json)>) = match inject {
        Injection::Bearer => ("bearer", vec![]),
        Injection::Basic { username } => ("basic", vec![("username", text(username))]),
        Injection::BasicPair { key } => ("basic_pair", vec![("key", text(key.as_str()))]),
        Injection::Header { name, prefix } => (
            "header",
            vec![("name", text(name)), ("prefix", text(prefix))],
        ),
        Injection::Query { name } => ("query", vec![("name", text(name))]),
        Injection::AwsSigv4 { region, service } => (
            "aws_sigv4",
            vec![("region", text(region)), ("service", text(service))],
        ),
        Injection::SqlPassword => ("sql_password", vec![]),
        Injection::OauthAccessToken => ("oauth_access_token", vec![]),
        Injection::Xoauth2 => ("xoauth2", vec![]),
        Injection::Env { name } => ("env", vec![("name", text(name))]),
        Injection::ProxyBasic { username } => ("proxy_basic", vec![("username", text(username))]),
        Injection::Socks5Userpass { username } => {
            ("socks5_userpass", vec![("username", text(username))])
        }
        // Never written: `check` refuses it first. No reader knows this kind.
        Injection::Rules => ("rules", vec![]),
    };
    let mut members = vec![("kind", text(kind))];
    members.extend(extra);
    object(members)
}

pub(crate) fn check(plain: &ItemPlain) -> Result<(), Code> {
    let external = match &plain.content {
        Content::Value(value) => rules::value(&plain.inject, value),
        Content::External(external) => rules::external_path(&external.path),
        // A sealed form is the managed vault's: no item of this codec holds one.
        Content::Fields(_) => false,
    };
    (external
        && rules::binding(&plain.binding)
        && rules::injection(&plain.inject)
        && rules::tags(&plain.tags)
        && rules::created(&plain.created_by, plain.created_at))
    .then_some(())
    .ok_or(Code::SecretValueInvalid)
}

/// The JCS bytes of a plaintext, after checking every field.
pub(crate) fn encode(plain: &ItemPlain) -> Result<Zeroizing<Vec<u8>>, Code> {
    check(plain)?;
    let mut members = vec![
        ("binding", binding_json(&plain.binding)),
        ("created_at", integer(plain.created_at)),
        ("created_by", text(&plain.created_by)),
        ("inject", inject_json(&plain.inject)),
        (
            "tags",
            Json::Array(plain.tags.iter().map(|tag| text(tag)).collect()),
        ),
    ];
    match &plain.content {
        Content::Value(value) => {
            members.push(("kind", text("value")));
            members.push((
                "value",
                Json::String(std::mem::take(&mut *b64::encode(value.expose()))),
            ));
        }
        Content::Fields(_) => return Err(Code::SecretValueInvalid),
        Content::External(external) => {
            members.push(("kind", text("external")));
            members.push((
                "external",
                object(vec![
                    (
                        "adapter_item",
                        Json::String(external.adapter_item.to_string()),
                    ),
                    ("path", text(&external.path)),
                    ("source", text(external.source.as_str())),
                ]),
            ));
        }
    }
    let mut tree = object(members);
    // Sized up front for the largest plaintext (a 64 KiB value is 87,382 base64 characters), so
    // the text never grows and leaves a copy in freed memory.
    let mut text = Zeroizing::new(String::with_capacity(PLAIN_CAPACITY));
    let out = canonicalize_into(&tree, "item", &mut text)
        .map(|()| Zeroizing::new(std::mem::take(&mut *text).into_bytes()));
    scrub(&mut tree);
    out.map_err(|_| Code::SecretValueInvalid)
}
