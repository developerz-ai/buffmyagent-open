//! A connector's `env`: literals or secret references, by name. A server's environment is built
//! from nothing (`PATH`, a private `HOME`, `LANG`) plus these, and a name that would steer the
//! runner, the loader or the interpreter is refused whatever its value. The cloud relays
//! [`DENIED_NAMES`] and [`DENIED_PREFIXES`] to 103's form.

use bma_broker::Refusal;
use bma_types::{Code, ItemId};
use serde::Deserialize;

/// Names refused outright (compared in upper case).
pub const DENIED_NAMES: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TMPDIR",
    "TMP",
    "TEMP",
    "TZ",
    "LANG",
    "LANGUAGE",
    "PWD",
    "OLDPWD",
    "IFS",
    "ENV",
    "BASH_ENV",
    "CDPATH",
    "PERL5LIB",
    "PERL5OPT",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "GCONV_PATH",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "VIRTUAL_ENV",
    "SSLKEYLOGFILE",
    "GLIBC_TUNABLES",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "RES_OPTIONS",
    "CLASSPATH",
    "PHPRC",
    "PHP_INI_SCAN_DIR",
    "GODEBUG",
    "GOFLAGS",
];

/// Name prefixes refused (compared in upper case): the loader, the allocator, locales, TLS and
/// resolver settings, the runners' and the interpreters' own configuration (any name a runtime
/// documents as changing what code it loads), our own names.
pub const DENIED_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "LC_",
    "NODE_",
    "NPM_",
    "YARN_",
    "COREPACK_",
    "UV_",
    "PIP_",
    "PYTHON",
    "CONDA_",
    "DOCKER_",
    "CONTAINERD_",
    "GIT_",
    "XDG_",
    "BMA_",
    "MALLOC_",
    "OPENSSL_",
    "BUN_",
    "DENO_",
    "ELECTRON_",
    "DOTNET_",
    "CORECLR_",
    "COMPLUS_",
    "LUA_",
    "GEM_",
    "RUBY",
    "PERL",
    "JAVA_",
    "JDK_",
];

/// Name suffixes refused: every proxy setting (`HTTP_PROXY`, `NO_PROXY`, ...).
pub const DENIED_SUFFIXES: &[&str] = &["_PROXY"];

/// The most variables a connector sets.
pub const MAX_ENV: usize = 64;
const MAX_VALUE: usize = 32 * 1024;

/// One variable of a connector, as the frame carries it: a literal `value`, or a secret
/// `reference` with its sealed `item`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvEntry {
    /// `[A-Z_][A-Z0-9_]{0,63}`.
    pub name: String,
    /// A literal value.
    #[serde(default)]
    pub value: Option<String>,
    /// `bma://`, `op://` or `bw://` text.
    #[serde(default)]
    pub reference: Option<String>,
    /// The sealed item behind `reference`.
    #[serde(default)]
    pub item: Option<ItemId>,
    /// The secret was revoked by a person.
    #[serde(default)]
    pub revoked: bool,
    /// Unix seconds, when the secret expires.
    #[serde(default)]
    pub expires_at: Option<u64>,
}

impl std::fmt::Debug for EnvEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvEntry")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// True when `name` may be set by a connector.
#[must_use]
pub fn allowed_name(name: &str) -> bool {
    let grammar = (1..=64).contains(&name.len())
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    let upper = name.to_ascii_uppercase();
    grammar
        && !DENIED_NAMES.contains(&upper.as_str())
        && !DENIED_PREFIXES.iter().any(|p| upper.starts_with(p))
        && !DENIED_SUFFIXES.iter().any(|s| upper.ends_with(s))
}

/// Checks every entry before anything is resolved.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` with cause `env` for a denied, malformed or repeated name, an entry
/// that is neither a literal nor a reference, or a literal too long or holding a NUL. Nothing of
/// the entry is echoed.
pub fn check(entries: &[EnvEntry]) -> Result<(), Refusal> {
    let invalid = || Refusal::from(Code::BrokerRequestInvalid).with_cause("env");
    if entries.len() > MAX_ENV {
        return Err(invalid());
    }
    for (at, entry) in entries.iter().enumerate() {
        if !allowed_name(&entry.name) || entries[..at].iter().any(|e| e.name == entry.name) {
            return Err(invalid());
        }
        match (&entry.value, &entry.reference, entry.item) {
            (Some(value), None, None) if value.len() <= MAX_VALUE && !value.contains('\0') => {}
            (None, Some(_), Some(_)) => {}
            _ => return Err(invalid()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hijacking_names_are_refused() {
        for name in [
            "NODE_OPTIONS",
            "LD_PRELOAD",
            "PATH",
            "HOME",
            "NPM_CONFIG_REGISTRY",
            "npm_config_registry",
            "UV_INDEX_URL",
            "DOCKER_HOST",
            "PYTHONPATH",
            "HTTPS_PROXY",
            "BMA_RUN_HANDLE",
            "DYLD_INSERT_LIBRARIES",
            "1ABC",
            "",
        ] {
            assert!(!allowed_name(name), "{name}");
        }
        for name in ["API_TOKEN", "GITHUB_TOKEN", "MY_SETTING_2"] {
            assert!(allowed_name(name), "{name}");
        }
    }

    #[test]
    fn names_that_load_code_or_steer_tls_and_dns_are_refused() {
        for name in [
            "OPENSSL_CONF",
            "OPENSSL_MODULES",
            "SSLKEYLOGFILE",
            "GLIBC_TUNABLES",
            "MALLOC_CHECK_",
            "MALLOC_ARENA_MAX",
            "HOSTALIASES",
            "LOCALDOMAIN",
            "RES_OPTIONS",
            "BUN_CONFIG_REGISTRY",
            "DENO_DIR",
            "ELECTRON_RUN_AS_NODE",
            "CLASSPATH",
            "DOTNET_STARTUP_HOOKS",
            "CORECLR_PROFILER_PATH",
            "LUA_INIT",
            "PHPRC",
            "GEM_PATH",
            "GODEBUG",
        ] {
            assert!(!allowed_name(name), "{name}");
        }
    }
}
