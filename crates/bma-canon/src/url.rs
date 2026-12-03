//! URL rules of the canonical request. The producer normalizes once; every verifier runs these
//! checks and refuses. It never normalizes again: two normalizers that differ would sign two
//! requests for one target.
//!
//! Each check answers the broken rule as a short phrase, or `None` when the URL is in its one
//! canonical spelling.

use crate::url_ipv6::ipv6_rule;

const MAX_URL_BYTES: usize = 8192;
const MAX_PORT: u32 = 65535;

fn all(text: &str, allowed: impl Fn(u8) -> bool) -> bool {
    text.bytes().all(allowed)
}

fn lower_alnum(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

/// `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`
fn host_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    match (bytes.first(), bytes.last()) {
        (Some(&first), Some(&last)) => {
            bytes.len() <= 63
                && lower_alnum(first)
                && lower_alnum(last)
                && all(label, |byte| lower_alnum(byte) || byte == b'-')
        }
        _ => false,
    }
}

/// `^\d+$`
fn decimal(text: &str) -> bool {
    !text.is_empty() && all(text, |byte| byte.is_ascii_digit())
}

/// A host whose last label is a number is an IPv4 address to every URL parser, in many spellings
/// (`127.1`, `0x7f.0.0.1`, `2130706433`). Only four decimal octets without leading zeros pass.
fn looks_numeric(label: &str) -> bool {
    decimal(label)
        || label.strip_prefix("0x").is_some_and(|hex| {
            all(hex, |byte| {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            })
        })
}

fn ipv4_rule(host: &str) -> Option<&'static str> {
    let octets: Vec<&str> = host.split('.').collect();
    let canonical = octets.len() == 4
        && octets.iter().all(|octet| {
            decimal(octet)
                && octet.len() <= 3
                && (*octet == "0" || !octet.starts_with('0'))
                && octet.parse::<u32>().is_ok_and(|value| value < 256)
        });
    (!canonical).then_some("IPv4 host is not four decimal octets")
}

fn name_rule(host: &str) -> Option<&'static str> {
    if host != host.to_ascii_lowercase() {
        return Some("uppercase host");
    }
    if host.ends_with('.') {
        return Some("host has a trailing dot");
    }
    if host.is_empty() || host.len() > 253 {
        return Some("host length");
    }
    let labels: Vec<&str> = host.split('.').collect();
    if !labels.iter().all(|label| host_label(label)) {
        return Some("host is not lowercase ASCII labels");
    }
    if labels.last().is_some_and(|last| looks_numeric(last)) {
        return ipv4_rule(host);
    }
    None
}

/// The host, and the port as text when the authority names one.
fn split_authority(authority: &str) -> (&str, Option<&str>) {
    let port_at = if authority.starts_with('[') {
        let from = authority.find(']').unwrap_or(0);
        authority[from..].find(':').map(|at| at + from)
    } else {
        authority.find(':')
    };
    match port_at {
        None => (authority, None),
        Some(at) => (&authority[..at], Some(&authority[at + 1..])),
    }
}

fn port_rule(port: &str) -> Option<&'static str> {
    let canonical = decimal(port)
        && port.len() <= 5
        && !port.starts_with('0')
        && port.parse::<u32>().is_ok_and(|value| value <= MAX_PORT);
    (!canonical).then_some("port is not 1 to 65535 without zeros")
}

fn authority_rule(authority: &str, port_required: bool) -> Option<&'static str> {
    if authority.contains('@') {
        return Some("userinfo");
    }
    if !authority.starts_with('[') && authority.matches(':').count() > 1 {
        return Some("IPv6 host without brackets");
    }
    let (host, port) = split_authority(authority);
    let host_fault = if host.starts_with('[') {
        ipv6_rule(host)
    } else {
        name_rule(host)
    };
    if host_fault.is_some() {
        return host_fault;
    }
    match port {
        None => port_required.then_some("port is missing"),
        Some(port) => port_rule(port),
    }
}

fn percent_rule(text: &str) -> Option<&'static str> {
    let bytes = text.as_bytes();
    for (at, _) in text.match_indices('%') {
        let hex = bytes.get(at + 1..at + 3).unwrap_or_default();
        if hex.len() != 2 || !hex.iter().all(u8::is_ascii_hexdigit) {
            return Some("percent sign without two hex digits");
        }
        if hex.iter().any(u8::is_ascii_lowercase) {
            return Some("lowercase percent escape");
        }
    }
    None
}

fn path_rule(path: &str) -> Option<&'static str> {
    if !path.starts_with('/') {
        return Some("path does not start with /");
    }
    for segment in path.split('/') {
        let plain = segment.replace("%2E", ".").replace("%2e", ".");
        if plain == "." || plain == ".." {
            return Some(if plain == segment {
                "dot segment"
            } else {
                "encoded dot segment"
            });
        }
    }
    None
}

fn common_rule(url: &str) -> Option<&'static str> {
    if !all(url, |byte| (0x21..=0x7e).contains(&byte)) {
        return Some("not printable ASCII");
    }
    if url.len() > MAX_URL_BYTES {
        return Some("longer than 8192 bytes");
    }
    url.contains('\\').then_some("backslash")
}

/// `https://host[:port]/path[?query]`.
#[must_use]
pub fn http_url_rule(url: &str) -> Option<&'static str> {
    if let Some(fault) = common_rule(url) {
        return Some(fault);
    }
    if url.contains('#') {
        return Some("fragment");
    }
    let Some(rest) = url.strip_prefix("https://") else {
        let uppercase = url.to_ascii_lowercase().starts_with("https://");
        return Some(if uppercase {
            "uppercase scheme"
        } else {
            "scheme is not https"
        });
    };
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, after_authority) = rest.split_at(authority_end);
    if let Some(fault) = authority_rule(authority, false) {
        return Some(fault);
    }
    if split_authority(authority).1 == Some("443") {
        return Some("default port");
    }
    let path = after_authority.split('?').next().unwrap_or_default();
    path_rule(path).or_else(|| percent_rule(after_authority))
}

/// `postgres://host:port/database` or `mysql://host:port/database`. No user, explicit port.
#[must_use]
pub fn sql_url_rule(url: &str) -> Option<&'static str> {
    if let Some(fault) = common_rule(url) {
        return Some(fault);
    }
    let Some(rest) = ["postgres://", "mysql://"]
        .iter()
        .find_map(|scheme| url.strip_prefix(scheme))
    else {
        return Some("scheme is not postgres or mysql");
    };
    let Some((authority, database)) = rest.split_once('/') else {
        return Some("database is missing");
    };
    if let Some(fault) = authority_rule(authority, true) {
        return Some(fault);
    }
    (!database_name(database)).then_some("database name")
}

/// `^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$`
fn database_name(name: &str) -> bool {
    let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    name.as_bytes().first().is_some_and(|&first| word(first))
        && name.len() <= 63
        && all(name, |byte| word(byte) || byte == b'.' || byte == b'-')
}

/// `mcp+https://host[:port]/path#tool`: the HTTP rules, then exactly one tool name.
#[must_use]
pub fn mcp_url_rule(url: &str) -> Option<&'static str> {
    let Some(rest) = url.strip_prefix("mcp+") else {
        return Some("scheme is not mcp+https");
    };
    if !rest.starts_with("https://") {
        return Some("scheme is not mcp+https");
    }
    let Some((target, tool)) = rest.split_once('#') else {
        return Some("tool is missing");
    };
    if let Some(fault) = http_url_rule(target) {
        return Some(fault);
    }
    let tool_ok = (1..=128).contains(&tool.len())
        && all(tool, |byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
        });
    (!tool_ok).then_some("tool name")
}

/// The rule a URL breaks for its method, or `None`. `SQL` and `MCP` have their own forms.
#[must_use]
pub fn url_rule(method: &str, url: &str) -> Option<&'static str> {
    match method {
        "SQL" => sql_url_rule(url),
        "MCP" => mcp_url_rule(url),
        _ => http_url_rule(url),
    }
}
