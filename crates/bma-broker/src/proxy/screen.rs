//! The target screen of a proxied hop (104/20, "How DNS pinning and the tunnel interact"). The
//! proxy resolves the target, so the executor cannot pin its address: it refuses what it can
//! know is internal before a byte goes to the proxy, and TLS to the target name does the rest.

use bma_types::Code;

use crate::binding::Binding;
use crate::profile::Profile;
use crate::resolve::{DNS_DEADLINE, Resolve};
use crate::url::{BoundUrl, Host};

/// Names a proxy would resolve inside its own network.
const INTERNAL_SUFFIXES: [&str; 5] = [
    ".localhost",
    ".local",
    ".internal",
    ".svc",
    ".cluster.local",
];

/// Cloud instance metadata names that do not end in one of [`INTERNAL_SUFFIXES`].
const METADATA_NAMES: [&str; 5] = [
    "localhost",
    "metadata",
    "metadata.goog",
    "instance-data",
    "metadata.tencentyun.com",
];

/// True for a name the executor refuses to hand a proxy: `localhost` and the internal
/// suffixes, a metadata name, and a single label, which the proxy would complete with its own
/// search domains.
#[must_use]
pub fn is_internal_name(name: &str) -> bool {
    !name.contains('.')
        || METADATA_NAMES.contains(&name)
        || INTERNAL_SUFFIXES
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

/// Screens the target of a proxied hop. An IP literal is classified as without a proxy; an
/// internal name is refused; the cloud profile also resolves the name itself and refuses when
/// any answer is not one it may dial. Every refusal is [`Code::HostPrivateAddress`], except a
/// failed or slow lookup ([`Code::HostDns`], [`Code::HostTimeout`]).
pub(crate) async fn screen_target(
    url: &BoundUrl,
    binding: &Binding,
    profile: &Profile,
    resolver: &dyn Resolve,
) -> Result<(), Code> {
    let name = match url.host() {
        Host::Ip(ip) => {
            return if profile.admits(*ip, binding.allow_private()) {
                Ok(())
            } else {
                Err(Code::HostPrivateAddress)
            };
        }
        Host::Name(name) => name,
    };
    if is_internal_name(name) {
        return Err(Code::HostPrivateAddress);
    }
    if let Profile::Cloud { .. } = profile {
        let answers = tokio::time::timeout(DNS_DEADLINE, resolver.lookup(name))
            .await
            .map_err(|_| Code::HostTimeout)??;
        if answers.is_empty() {
            return Err(Code::HostDns);
        }
        if !answers.iter().all(|ip| profile.admits(*ip, false)) {
            return Err(Code::HostPrivateAddress);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::is_internal_name;

    #[test]
    fn internal_names_are_known_by_suffix_and_by_name() {
        for name in [
            "localhost",
            "db.localhost",
            "printer.local",
            "metadata.google.internal",
            "api.default.svc",
            "api.default.svc.cluster.local",
            "metadata",
            "metadata.goog",
            "intranet",
        ] {
            assert!(is_internal_name(name), "{name}");
        }
        for name in [
            "api.example.com",
            "localhost.example.com",
            "svc.example.com",
        ] {
            assert!(!is_internal_name(name), "{name}");
        }
    }
}
