//! Pool keys. Two callers share a pooled entry only when every part of the key is equal, so a key
//! names the whole security scope of what it holds: the org, the connection, the secret version
//! and, for HTTP, the proxy and the pinned address.

use std::hash::Hash;
use std::net::IpAddr;

use bma_types::{ConnectionId, ItemId, OrgId};

/// What every pool key says about itself: the parts a drain, a per-org cap and a breaker read.
pub trait Scoped: Clone + Eq + Hash + Send + Sync + 'static {
    /// The org the entry serves.
    fn org(&self) -> OrgId;
    /// The connection row it was opened for.
    fn connection(&self) -> ConnectionId;
    /// The sealed item whose secret it was opened with, if any.
    fn item(&self) -> Option<ItemId>;
}

/// A secret and its version: a rotation is a new version, so a new key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecretVersion {
    /// The item that answered.
    pub item: ItemId,
    /// Its version.
    pub version: u64,
}

/// The proxy a connection goes through (slice 20): its row and the version of its own secret,
/// from [`ProxyHop::pool_key`](crate::ProxyHop::pool_key). `None` in a key is a direct dial; a
/// direct entry is never handed to a proxied caller.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProxyKey {
    /// The proxy row's id.
    pub id: String,
    /// The version of the proxy's credential; 0 for a proxy without one.
    pub secret_version: u64,
}

/// The part of an HTTP key the caller knows before the dial.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HttpScope {
    /// The org.
    pub org: OrgId,
    /// The connection.
    pub connection: ConnectionId,
    /// The secret and its version; `None` for a connection without one.
    pub secret: Option<SecretVersion>,
    /// The proxy, or `None` for a direct dial.
    pub proxy: Option<ProxyKey>,
}

/// An HTTP connection's key: the scope, the host TLS verified, the port, and the pinned
/// addresses it was screened at.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HttpKey {
    /// Who may use it.
    pub scope: HttpScope,
    /// The host name TLS verified, as the URL normalized it.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The screened addresses of the pin this connection was dialed from.
    pub pin: Vec<IpAddr>,
}

impl Scoped for HttpKey {
    fn org(&self) -> OrgId {
        self.scope.org
    }

    fn connection(&self) -> ConnectionId {
        self.scope.connection
    }

    fn item(&self) -> Option<ItemId> {
        self.scope.secret.map(|secret| secret.item)
    }
}

/// Which entries a drain closes. Every part given must match; an empty `items` matches any.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DrainScope {
    /// Only this org's entries, or every org's (the kill switch of a whole process).
    pub org: Option<OrgId>,
    /// Only this connection's entries.
    pub connection: Option<ConnectionId>,
    /// Only entries opened with one of these items (`secret.evict`, a version change).
    pub items: Vec<ItemId>,
}

impl DrainScope {
    /// True when `key` is inside the scope.
    #[must_use]
    pub fn matches<K: Scoped>(&self, key: &K) -> bool {
        self.matches_parts(key.org(), key.connection(), key.item().into_iter())
    }

    /// True when an entry or a call with these parts is inside the scope.
    pub fn matches_parts(
        &self,
        org: OrgId,
        connection: ConnectionId,
        mut items: impl Iterator<Item = ItemId>,
    ) -> bool {
        self.org.is_none_or(|want| want == org)
            && self.connection.is_none_or(|want| want == connection)
            && (self.items.is_empty() || items.any(|item| self.items.contains(&item)))
    }
}
