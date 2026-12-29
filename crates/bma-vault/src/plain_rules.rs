//! The rule each field of `ItemPlain` follows, checked before sealing and after opening. Each
//! answers `true` when the field is in its one accepted form.

use std::collections::HashSet;
use std::str::FromStr;

use bma_types::OrgId;

use crate::format::MAX_INTEGER;
use crate::plain::{Injection, ItemBinding, SecretValue};

const MAX_HOSTS: usize = 32;
const MAX_PORTS: usize = 16;
const MAX_TAGS: usize = 16;
const MAX_PATH: usize = 512;

fn all_bytes(
    text: &str,
    range: std::ops::RangeInclusive<usize>,
    allowed: impl Fn(u8) -> bool,
) -> bool {
    range.contains(&text.len()) && text.bytes().all(allowed)
}

fn lower_alnum_dash(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
}

fn distinct<T: std::hash::Hash + Eq>(items: &[T]) -> bool {
    let mut seen = HashSet::new();
    items.iter().all(|item| seen.insert(item))
}

/// A lowercase hyphenated UUID, the one spelling `bma-types` accepts.
pub(crate) fn is_uuid(text: &str) -> bool {
    OrgId::from_str(text).is_ok()
}

/// Host pattern characters: lowercase letters, digits, `.`, `-`, a leading `*.`, or a bracketed
/// IPv6 literal. The broker normalizes and refuses the rest (slice 104/03).
fn is_host_pattern(text: &str) -> bool {
    if let Some(inner) = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return all_bytes(inner, 2..=45, |byte| {
            byte.is_ascii_hexdigit() || byte == b':' || byte == b'.'
        }) && inner.bytes().all(|byte| !byte.is_ascii_uppercase());
    }
    let name = text.strip_prefix("*.").unwrap_or(text);
    all_bytes(name, 1..=253, |byte| lower_alnum_dash(byte) || byte == b'.')
}

fn is_database(text: &str) -> bool {
    all_bytes(text, 1..=63, |byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
    }) && !text.starts_with(['.', '-'])
}

pub(crate) fn binding(binding: &ItemBinding) -> bool {
    let shape = (1..=MAX_HOSTS).contains(&binding.hosts.len())
        && (1..=MAX_PORTS).contains(&binding.ports.len())
        && binding.hosts.iter().all(|host| is_host_pattern(host))
        && binding.ports.iter().all(|port| *port > 0)
        && distinct(&binding.hosts)
        && distinct(&binding.ports);
    let sql = binding.database.as_deref().is_none_or(|database| {
        is_database(database) && binding.hosts.len() == 1 && binding.ports.len() == 1
    });
    shape && sql
}

pub(crate) fn injection(inject: &Injection) -> bool {
    match inject {
        Injection::Bearer
        | Injection::BasicPair { .. }
        | Injection::SqlPassword
        | Injection::OauthAccessToken
        | Injection::Xoauth2 => true,
        // Only beside a sealed form, which this codec does not write.
        Injection::Rules => false,
        Injection::Basic { username } => all_bytes(username, 0..=256, |byte| {
            byte != b':' && !byte.is_ascii_control()
        }),
        // A proxy login: 1 to 255 bytes, the most a SOCKS5 handshake carries.
        Injection::ProxyBasic { username } | Injection::Socks5Userpass { username } => {
            all_bytes(username, 1..=255, |byte| {
                byte != b':' && !byte.is_ascii_control()
            })
        }
        Injection::Header { name, prefix } => {
            all_bytes(name, 1..=64, lower_alnum_dash)
                && all_bytes(prefix, 0..=64, |byte| (0x20..0x7f).contains(&byte))
        }
        Injection::Query { name } => all_bytes(name, 1..=64, |byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
        }),
        Injection::AwsSigv4 { region, service } => {
            all_bytes(region, 1..=32, lower_alnum_dash)
                && all_bytes(service, 1..=32, lower_alnum_dash)
        }
        Injection::Env { name } => {
            all_bytes(name, 1..=64, |byte| {
                byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'
            }) && !name.starts_with(|c: char| c.is_ascii_digit())
        }
    }
}

/// Whether `value` can be sent as `inject` says: only a pair has a shape of its own.
pub(crate) fn value(inject: &Injection, value: &SecretValue) -> bool {
    match inject {
        Injection::BasicPair { key } => key.halves(value.expose()).is_some(),
        _ => true,
    }
}

pub(crate) fn tags(tags: &[String]) -> bool {
    tags.len() <= MAX_TAGS
        && distinct(tags)
        && tags
            .iter()
            .all(|tag| all_bytes(tag, 1..=32, lower_alnum_dash))
}

/// An external path: printable, no control character, at most 512 bytes. The grammar of each
/// scheme is the resolver's (slice 104/07).
pub(crate) fn external_path(path: &str) -> bool {
    (1..=MAX_PATH).contains(&path.len()) && !path.chars().any(char::is_control)
}

pub(crate) fn created(created_by: &str, created_at: u64) -> bool {
    is_uuid(created_by) && created_at <= MAX_INTEGER
}
