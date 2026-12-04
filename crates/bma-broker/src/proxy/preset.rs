//! [`ProxyPreset`]: the fields of one entry of the app's provider file (`103`, contract
//! "Recommended providers") that the executor reads. Presets are data, never code: this crate
//! holds only their shape and the check of a call's parameters against a preset's rules.

use std::collections::BTreeMap;

use bma_types::Code;
use serde::Deserialize;

use super::ProxyKind;
use super::username::{MAX_PARAM_BYTES, ProxyParams};

/// One provider preset.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyPreset {
    /// Stable id, `[a-z0-9-]`.
    pub id: String,
    /// The provider's name, for people.
    pub name: String,
    /// The protocol.
    pub kind: ProxyKind,
    /// The proxy's host.
    pub host: String,
    /// The proxy's port.
    pub port: u16,
    /// A preset is listed only with a TLS endpoint, or with no login at all.
    pub tls_to_proxy: bool,
    /// For example `{user}-country-{country}-session-{session}`.
    pub username_template: String,
    /// Per parameter (`country`, `session`, `minutes`): its pattern and length.
    #[serde(default)]
    pub param_rules: BTreeMap<String, ParamRule>,
    /// `YYYY-MM-DD` of the last live test with a real account; `None` until one ran.
    #[serde(default)]
    pub tried_on: Option<String>,
    /// The provider's terms.
    pub terms_url: String,
    /// What a person should know.
    #[serde(default)]
    pub notes: String,
}

/// The rule of one parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamRule {
    /// The characters it may hold.
    pub pattern: ParamPattern,
    /// Its longest length in bytes, at most [`MAX_PARAM_BYTES`].
    pub max_len: u8,
}

/// Named character classes: a preset never carries a regular expression.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamPattern {
    /// `[0-9]`.
    Digits,
    /// `[a-z]`, as country codes are written by most providers.
    Lower,
    /// `[A-Z]`.
    Upper,
    /// `[A-Za-z0-9]`.
    Alnum,
    /// `[A-Za-z0-9_]`.
    AlnumUnderscore,
}

impl ParamPattern {
    fn admits(self, byte: u8) -> bool {
        match self {
            Self::Digits => byte.is_ascii_digit(),
            Self::Lower => byte.is_ascii_lowercase(),
            Self::Upper => byte.is_ascii_uppercase(),
            Self::Alnum => byte.is_ascii_alphanumeric(),
            Self::AlnumUnderscore => byte.is_ascii_alphanumeric() || byte == b'_',
        }
    }
}

impl ProxyPreset {
    /// `params` for this preset: its template, and each set value under its rule. A parameter
    /// the preset has no rule for is [`Code::BrokerRequestInvalid`].
    pub fn params(
        &self,
        country: Option<&str>,
        session: Option<&str>,
        minutes: Option<&str>,
    ) -> Result<ProxyParams, Code> {
        for (name, value) in [
            ("country", country),
            ("session", session),
            ("minutes", minutes),
        ] {
            let Some(value) = value else { continue };
            let rule = self
                .param_rules
                .get(name)
                .ok_or(Code::BrokerRequestInvalid)?;
            let fits = !value.is_empty()
                && value.len() <= usize::from(rule.max_len).min(MAX_PARAM_BYTES)
                && value.bytes().all(|b| rule.pattern.admits(b));
            if !fits {
                return Err(Code::BrokerRequestInvalid);
            }
        }
        Ok(ProxyParams {
            username_template: Some(self.username_template.clone()),
            country: country.map(Into::into),
            session: session.map(Into::into),
            minutes: minutes.map(Into::into),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preset() -> ProxyPreset {
        serde_json::from_value(serde_json::json!({
            "id": "example",
            "name": "Example",
            "kind": "http_connect",
            "host": "proxy.example.com",
            "port": 8443,
            "tls_to_proxy": true,
            "username_template": "{user}-country-{country}",
            "param_rules": { "country": { "pattern": "lower", "max_len": 2 } },
            "tried_on": null,
            "terms_url": "https://example.com/terms",
            "notes": ""
        }))
        .unwrap()
    }

    #[test]
    fn a_preset_checks_each_parameter_by_its_rule() {
        let preset = preset();
        let params = preset.params(Some("de"), None, None).unwrap();
        assert_eq!(
            super::super::render("acct", &params).unwrap(),
            "acct-country-de"
        );
        for bad in [Some("DE"), Some("deu"), Some("")] {
            assert_eq!(
                preset.params(bad, None, None),
                Err(Code::BrokerRequestInvalid)
            );
        }
        assert_eq!(
            preset.params(None, Some("s1"), None),
            Err(Code::BrokerRequestInvalid)
        );
    }
}
