//! Name resolution through `hickory-resolver`, never the system's `getaddrinfo`, and the
//! screening of every answer against the [`Profile`].

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

use bma_types::Code;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::LookupIpStrategy;

use crate::binding::Binding;
use crate::profile::Profile;
use crate::url::{BoundUrl, Host};

/// How long a lookup of A and AAAA may take.
pub const DNS_DEADLINE: Duration = Duration::from_secs(5);

/// The future a [`Resolve`] returns.
pub type Lookup<'a> = Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, Code>> + Send + 'a>>;

/// Answers the A and AAAA records of a name. A seam: tests answer from a script.
pub trait Resolve: Send + Sync {
    /// Every address `name` resolves to. A failure is [`Code::HostDns`].
    fn lookup<'a>(&'a self, name: &'a str) -> Lookup<'a>;
}

/// The production resolver: the system's name servers, A and AAAA, no search domains.
pub struct HickoryResolve {
    resolver: TokioResolver,
}

impl HickoryResolve {
    /// Reads the system's resolver configuration (`/etc/resolv.conf`, the Windows registry).
    pub fn from_system() -> Result<Self, Code> {
        let mut builder = TokioResolver::builder_tokio().map_err(|_| Code::HostDns)?;
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        builder.options_mut().ndots = 0;
        let resolver = builder.build().map_err(|_| Code::HostDns)?;
        Ok(Self { resolver })
    }
}

impl Resolve for HickoryResolve {
    fn lookup<'a>(&'a self, name: &'a str) -> Lookup<'a> {
        Box::pin(async move {
            // A trailing dot makes the name absolute: no search domain is ever appended.
            let answer = self
                .resolver
                .lookup_ip(format!("{name}."))
                .await
                .map_err(|_| Code::HostDns)?;
            Ok(answer.iter().collect())
        })
    }
}

/// The addresses a dial may use, all of them screened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Screened {
    /// Every address, in the resolver's order.
    pub addrs: Vec<IpAddr>,
    /// True when any address is not public (a helper's local connection).
    pub private: bool,
}

/// Resolves the URL's host (an IP literal is its own answer) and screens every answer. One
/// refused answer refuses the whole dial with [`Code::HostPrivateAddress`]: a mixed answer is
/// the signature of DNS rebinding, so it is never filtered and continued. No answer is
/// [`Code::HostDns`]; past [`DNS_DEADLINE`] is [`Code::HostTimeout`].
pub async fn screen(
    url: &BoundUrl,
    binding: &Binding,
    profile: &Profile,
    resolver: &dyn Resolve,
) -> Result<Screened, Code> {
    let addrs = match url.host() {
        Host::Ip(ip) => vec![*ip],
        Host::Name(name) => tokio::time::timeout(DNS_DEADLINE, resolver.lookup(name))
            .await
            .map_err(|_| Code::HostTimeout)??,
    };
    if addrs.is_empty() {
        return Err(Code::HostDns);
    }
    if !addrs
        .iter()
        .all(|ip| profile.admits(*ip, binding.allow_private()))
    {
        return Err(Code::HostPrivateAddress);
    }
    let private = addrs
        .iter()
        .any(|ip| crate::addr::classify(*ip) != crate::addr::AddrClass::Public);
    Ok(Screened { addrs, private })
}
