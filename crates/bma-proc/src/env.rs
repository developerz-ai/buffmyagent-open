//! A run's environment, built from nothing (slice step 1), and its proxy (step 7).
//!
//! | Source | Names |
//! |---|---|
//! | the daemon's own values, passed in by the binary | `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LANGUAGE`, `LC_*`, `TZ`, `TMPDIR`, `TMP`, `TEMP` |
//! | what the person listed locally | any other name except `BMA_*` and the proxy names |
//! | ours | `BMA_RUN_HANDLE` only |
//! | [`ProxySetting`] with no login | `HTTPS_PROXY`, `ALL_PROXY` (and their lower-case forms) |
//!
//! The daemon's own environment is never inherited: the spawn clears it. There is no
//! `Deserialize` here: nothing from a frame becomes a variable.

use std::ffi::{OsStr, OsString};
use std::fmt;

use bma_types::Code;

/// The variable that carries the run's handle (slice 08).
pub const RUN_HANDLE_VAR: &str = "BMA_RUN_HANDLE";

const BASE: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "TZ", "TMPDIR", "TMP", "TEMP",
];
const PROXY_NAMES: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "FTP_PROXY",
];

/// The variables a run starts with. Values are never printed.
#[derive(Clone, Default)]
pub struct ChildEnv {
    vars: Vec<(String, OsString)>,
}

impl fmt::Debug for ChildEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.vars.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("ChildEnv").field("names", &names).finish()
    }
}

impl ChildEnv {
    /// An empty environment.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the daemon's value of one allow-listed base name (`PATH`, `HOME`, a locale, a temp
    /// directory). Any other name is [`Code::HelperPathRefused`]: the base is fixed here.
    pub fn base(mut self, name: &str, value: impl AsRef<OsStr>) -> Result<Self, Code> {
        if !(BASE.contains(&name) || name.starts_with("LC_")) || !well_formed(name) {
            return Err(Code::HelperPathRefused);
        }
        self.put(name, value.as_ref())?;
        Ok(self)
    }

    /// Adds a variable the person listed at this machine. `BMA_*` names are ours and the proxy
    /// names are [`ChildEnv::proxy`]'s, so both are [`Code::HelperPathRefused`], as is a name
    /// that is not `[A-Za-z_][A-Za-z0-9_]*` or a value with a NUL byte.
    pub fn listed(mut self, name: &str, value: impl AsRef<OsStr>) -> Result<Self, Code> {
        let upper = name.to_ascii_uppercase();
        if !well_formed(name) || upper.starts_with("BMA_") || PROXY_NAMES.contains(&upper.as_str())
        {
            return Err(Code::HelperPathRefused);
        }
        self.put(name, value.as_ref())?;
        Ok(self)
    }

    /// Sets [`RUN_HANDLE_VAR`] to the run's handle text.
    pub fn run_handle(&mut self, handle: &str) -> Result<(), Code> {
        self.put(RUN_HANDLE_VAR, OsStr::new(handle))
    }

    /// The proxy variables for `proxy`, refused when it needs a login (see [`ProxySetting`]).
    pub(crate) fn proxy(&mut self, proxy: &ProxySetting) -> Result<(), Code> {
        let address = proxy.check()?;
        for name in ["HTTPS_PROXY", "ALL_PROXY", "https_proxy", "all_proxy"] {
            self.put(name, OsStr::new(address))?;
        }
        Ok(())
    }

    /// The names and values, in order.
    pub(crate) fn pairs(&self) -> impl Iterator<Item = (&str, &OsStr)> {
        self.vars
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_os_str()))
    }

    fn put(&mut self, name: &str, value: &OsStr) -> Result<(), Code> {
        if value.as_encoded_bytes().contains(&0) {
            return Err(Code::HelperPathRefused);
        }
        self.vars.retain(|(held, _)| held != name);
        self.vars.push((name.to_owned(), value.to_owned()));
        Ok(())
    }
}

fn well_formed(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// The proxy a person set for runs. A run's process is the agent, so whatever is in its
/// environment can reach the model: only a proxy with no login is ever handed to it.
#[derive(Clone)]
pub struct ProxySetting {
    /// `scheme://host:port`, as the person wrote it.
    pub address: String,
    /// The proxy needs a login (held by the broker, never by a run).
    pub needs_login: bool,
}

impl fmt::Debug for ProxySetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxySetting")
            .field("needs_login", &self.needs_login)
            .finish_non_exhaustive()
    }
}

impl ProxySetting {
    /// The address, when a run may have it. [`Code::HostProxyRefused`] for a proxy that needs a
    /// login, an address carrying userinfo (any `@`), whitespace or a control character, or a
    /// scheme other than `http`, `https`, `socks5`, `socks5h`. The address is not echoed.
    pub fn check(&self) -> Result<&str, Code> {
        let address = self.address.as_str();
        let (scheme, rest) = address.split_once("://").ok_or(Code::HostProxyRefused)?;
        let clean = !address.contains('@')
            && !address.chars().any(|c| c.is_whitespace() || c.is_control())
            && ["http", "https", "socks5", "socks5h"]
                .contains(&scheme.to_ascii_lowercase().as_str())
            && !rest.is_empty()
            && !rest.starts_with([':', '/']);
        if self.needs_login || !clean {
            tracing::warn!(
                "a proxy that needs a login, or is not a plain address, is never given to a run"
            );
            return Err(Code::HostProxyRefused);
        }
        Ok(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_base_is_fixed_and_ours_is_not_listable() {
        assert_eq!(
            ChildEnv::new().base("LD_PRELOAD", "x").err(),
            Some(Code::HelperPathRefused)
        );
        assert!(ChildEnv::new().base("LC_ALL", "C").is_ok());
        for name in [
            "BMA_RUN_HANDLE",
            "bma_x",
            "https_proxy",
            "ALL_PROXY",
            "1X",
            "A=B",
            "",
        ] {
            assert_eq!(
                ChildEnv::new().listed(name, "v").err(),
                Some(Code::HelperPathRefused),
                "{name}"
            );
        }
        assert_eq!(
            ChildEnv::new().listed("EDITOR", "a\0b").err(),
            Some(Code::HelperPathRefused)
        );
    }

    #[test]
    fn debug_prints_names_only() {
        let env = ChildEnv::new().listed("EDITOR", "value-here").unwrap();
        assert!(!format!("{env:?}").contains("value-here"));
        let proxy = ProxySetting {
            address: "http://user:pw@proxy.example.com:3128".into(),
            needs_login: false,
        };
        assert!(!format!("{proxy:?}").contains("pw"));
    }

    #[test]
    fn a_proxy_with_a_login_is_refused_without_echo() {
        for (address, needs_login) in [
            ("http://user:pw@proxy.example.com:3128", false),
            ("http://proxy.example.com:3128", true),
            ("http://proxy.example.com:3128/@x", false),
            ("ftp://proxy.example.com", false),
            ("proxy.example.com:3128", false),
            ("http://proxy.example.com\n:3128", false),
            ("http://", false),
        ] {
            let setting = ProxySetting {
                address: address.into(),
                needs_login,
            };
            assert_eq!(setting.check(), Err(Code::HostProxyRefused), "{address}");
        }
        let open = ProxySetting {
            address: "http://proxy.example.com:3128".into(),
            needs_login: false,
        };
        assert_eq!(open.check(), Ok("http://proxy.example.com:3128"));
    }
}
