//! [`Binding`]: the hosts and ports a credential may reach. It comes from the sealed item, never
//! from a connection row, so the cloud cannot move a secret to another host.
//!
//! Matching is two hash-set lookups, never a suffix or a regular expression test (contracts,
//! "Engineering", host binding): the normalized host, then the host with its first label
//! replaced by `*`.

use std::collections::HashSet;
use std::net::IpAddr;
use std::str::FromStr;

use bma_types::Code;
use serde::{Deserialize, Deserializer};

use crate::url::{BoundUrl, Host, normalize_name};

/// One entry of a binding.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum HostPattern {
    /// That host only, normalized.
    Exact(String),
    /// `*.<parent>`: exactly one extra left-most label. Stored as written, `*.` included.
    Wildcard(String),
    /// That IP literal only.
    Ip(IpAddr),
}

impl HostPattern {
    /// Parses and normalizes a pattern. A `*` anywhere but a leading `*.`, a bare `*`, or `*.`
    /// over a public suffix (`*.com`, `*.co.uk`) is refused with [`Code::HostUrlInvalid`].
    pub fn parse(text: &str) -> Result<Self, Code> {
        let bare = text.strip_prefix('[').and_then(|t| t.strip_suffix(']'));
        if let Ok(ip) = IpAddr::from_str(bare.unwrap_or(text)) {
            return Ok(Self::Ip(ip));
        }
        if let Some(parent) = text.strip_prefix("*.") {
            let parent = name_pattern(parent)?;
            let is_suffix = psl::suffix_str(&parent) == Some(parent.as_str());
            if is_suffix || parent.contains('*') {
                return Err(Code::HostUrlInvalid);
            }
            return Ok(Self::Wildcard(format!("*.{parent}")));
        }
        if text.contains('*') {
            return Err(Code::HostUrlInvalid);
        }
        name_pattern(text).map(Self::Exact)
    }
}

/// A normalized name for a pattern. A name that ends in a number (`127.1`, `0x7f.1`,
/// `2130706433`) is refused: a URL parser reads that host as an IPv4 address, so the pattern
/// would silently match nothing. Write the address in its plain form instead.
fn name_pattern(text: &str) -> Result<String, Code> {
    let name = normalize_name(text)?;
    let last = name.rsplit('.').next().unwrap_or_default();
    let hex = last
        .strip_prefix("0x")
        .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
    if hex || last.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Code::HostUrlInvalid);
    }
    Ok(name)
}

impl FromStr for HostPattern {
    type Err = Code;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// The hosts and ports a credential may reach, and whether it may reach a private address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    names: HashSet<String>,
    ips: HashSet<IpAddr>,
    ports: HashSet<u16>,
    allow_private: bool,
}

impl Binding {
    /// A binding over `hosts` and `ports`. No ports means `[443]`. No hosts admits nothing.
    #[must_use]
    pub fn new(hosts: Vec<HostPattern>, ports: Vec<u16>, allow_private: bool) -> Self {
        let mut names = HashSet::new();
        let mut ips = HashSet::new();
        for host in hosts {
            match host {
                HostPattern::Exact(name) | HostPattern::Wildcard(name) => {
                    names.insert(name);
                }
                HostPattern::Ip(ip) => {
                    ips.insert(ip);
                }
            }
        }
        let ports = if ports.is_empty() {
            HashSet::from([443])
        } else {
            ports.into_iter().collect()
        };
        Self {
            names,
            ips,
            ports,
            allow_private,
        }
    }

    /// True when one pattern matches the host and the port is listed. An IP literal matches
    /// only that exact literal.
    #[must_use]
    pub fn admits(&self, url: &BoundUrl) -> bool {
        self.ports.contains(&url.port()) && self.admits_host(url.host())
    }

    /// [`Binding::admits`] as a refusal: [`Code::HostNotBound`].
    pub fn check(&self, url: &BoundUrl) -> Result<(), Code> {
        if self.admits(url) {
            Ok(())
        } else {
            Err(Code::HostNotBound)
        }
    }

    /// [`Binding::admits`] through an exact entry only: the port is listed and the host is a name
    /// or IP literal the binding names itself, never one a `*.` entry covers. A presigned link
    /// (104/28) is signed only for a host its sealed binding names exactly.
    #[must_use]
    pub fn names_exactly(&self, url: &BoundUrl) -> bool {
        self.ports.contains(&url.port())
            && match url.host() {
                Host::Ip(ip) => self.ips.contains(ip),
                Host::Name(name) => self.names.contains(name),
            }
    }

    fn admits_host(&self, host: &Host) -> bool {
        match host {
            Host::Ip(ip) => self.ips.contains(ip),
            Host::Name(name) => {
                self.names.contains(name)
                    || name
                        .split_once('.')
                        .is_some_and(|(_, parent)| self.names.contains(&format!("*.{parent}")))
            }
        }
    }

    /// Whether the person allowed a private or loopback address for this credential. Read only
    /// by the dial's address screening.
    #[must_use]
    pub fn allow_private(&self) -> bool {
        self.allow_private
    }
}

/// The sealed item's form: `{ "hosts": [...], "ports": [...], "allow_private": false }`. A
/// pattern that does not parse refuses the whole binding.
impl<'de> Deserialize<'de> for Binding {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            hosts: Vec<String>,
            #[serde(default)]
            ports: Vec<u16>,
            #[serde(default)]
            allow_private: bool,
        }
        let wire = Wire::deserialize(deserializer)?;
        let hosts = wire
            .hosts
            .iter()
            .map(|text| HostPattern::parse(text))
            .collect::<Result<Vec<_>, _>>()
            .map_err(serde::de::Error::custom)?;
        Ok(Self::new(hosts, wire.ports, wire.allow_private))
    }
}
