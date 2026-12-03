//! A proxy username from a preset's template (104/20, step 11). Only `{user}`, `{country}`,
//! `{session}` and `{minutes}` exist. A missing optional parameter drops its segment: the text
//! between the placeholder before it and itself. Every value is length checked and may not hold
//! `:` or a control character, so it can never end the username early or start a new line.

use bma_types::Code;

/// The longest parameter value, in bytes.
pub const MAX_PARAM_BYTES: usize = 64;
/// The longest template, in bytes.
pub const MAX_TEMPLATE_BYTES: usize = 256;
/// The longest username or password a SOCKS5 handshake can carry, and the cap for both kinds.
pub const MAX_LOGIN_BYTES: usize = 255;

/// The parameters a call applies to its proxy's username, with the template that places them.
/// Preset data from the app's registry; never a secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyParams {
    /// For example `{user}-country-{country}-session-{session}`. `None`: the username as sealed,
    /// and no parameter may be set.
    pub username_template: Option<String>,
    /// `{country}`.
    pub country: Option<String>,
    /// `{session}`.
    pub session: Option<String>,
    /// `{minutes}`.
    pub minutes: Option<String>,
}

impl ProxyParams {
    fn value(&self, name: &str) -> Option<&str> {
        match name {
            "country" => self.country.as_deref(),
            "session" => self.session.as_deref(),
            "minutes" => self.minutes.as_deref(),
            _ => None,
        }
    }

    fn set(&self) -> impl Iterator<Item = (&'static str, &str)> {
        [
            ("country", self.country.as_deref()),
            ("session", self.session.as_deref()),
            ("minutes", self.minutes.as_deref()),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
    }
}

/// Login text: 1 to [`MAX_LOGIN_BYTES`] bytes, no `:` and no control character.
#[must_use]
pub fn is_login_text(text: &str) -> bool {
    (1..=MAX_LOGIN_BYTES).contains(&text.len()) && is_plain(text)
}

fn is_plain(text: &str) -> bool {
    !text.chars().any(|c| c == ':' || c.is_control())
}

/// The username for `user` under `params`. [`Code::BrokerRequestInvalid`] for a value or a
/// template that breaks a rule, a parameter the template does not place, or a username past
/// [`MAX_LOGIN_BYTES`].
pub fn render(user: &str, params: &ProxyParams) -> Result<String, Code> {
    let invalid = Code::BrokerRequestInvalid;
    for (_, value) in params.set() {
        if value.is_empty() || value.len() > MAX_PARAM_BYTES || !is_plain(value) {
            return Err(invalid);
        }
    }
    let Some(template) = params.username_template.as_deref() else {
        return match params.set().next() {
            None if is_login_text(user) => Ok(user.to_owned()),
            _ => Err(invalid),
        };
    };
    if template.len() > MAX_TEMPLATE_BYTES || !is_plain(template) {
        return Err(invalid);
    }
    let (mut out, mut placed, mut users) = (String::new(), Vec::new(), 0);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let (literal, after) = rest.split_at(open);
        let close = after.find('}').ok_or(invalid)?;
        let name = after.get(1..close).ok_or(invalid)?;
        if literal.contains('}') {
            return Err(invalid);
        }
        let value = match name {
            "user" => {
                users += 1;
                Some(user)
            }
            "country" | "session" | "minutes" => params.value(name),
            _ => return Err(invalid),
        };
        placed.push(name);
        if let Some(value) = value {
            out.push_str(literal);
            out.push_str(value);
        }
        rest = after.get(close + 1..).ok_or(invalid)?;
    }
    if rest.contains('}') || users != 1 || params.set().any(|(name, _)| !placed.contains(&name)) {
        return Err(invalid);
    }
    out.push_str(rest);
    if is_login_text(&out) {
        Ok(out)
    } else {
        Err(invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(template: &str, country: Option<&str>, session: Option<&str>) -> ProxyParams {
        ProxyParams {
            username_template: Some(template.into()),
            country: country.map(Into::into),
            session: session.map(Into::into),
            minutes: None,
        }
    }

    #[test]
    fn a_template_places_values_and_drops_missing_segments() {
        let t = "{user}-country-{country}-session-{session}";
        assert_eq!(
            render("acct", &params(t, Some("de"), Some("s1"))).unwrap(),
            "acct-country-de-session-s1"
        );
        assert_eq!(
            render("acct", &params(t, None, Some("s1"))).unwrap(),
            "acct-session-s1"
        );
        assert_eq!(render("acct", &params(t, None, None)).unwrap(), "acct");
        let oxy = "customer-{user}-cc-{country}";
        assert_eq!(
            render("acct", &params(oxy, Some("US"), None)).unwrap(),
            "customer-acct-cc-US"
        );
    }

    #[test]
    fn a_value_that_could_end_the_login_is_refused() {
        let t = "{user}-country-{country}";
        for bad in ["de:pass", "de\r\nX: y", "", &"x".repeat(65)] {
            assert_eq!(
                render("acct", &params(t, Some(bad), None)),
                Err(Code::BrokerRequestInvalid),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_bad_template_or_an_unplaced_parameter_is_refused() {
        for t in [
            "{user",
            "{user}}",
            "{host}",
            "{user}-{user}",
            "no-user",
            "{user}:x",
        ] {
            assert_eq!(
                render("acct", &params(t, None, None)),
                Err(Code::BrokerRequestInvalid),
                "{t}"
            );
        }
        assert_eq!(
            render("acct", &params("{user}", Some("de"), None)),
            Err(Code::BrokerRequestInvalid)
        );
        let no_template = ProxyParams {
            country: Some("de".into()),
            ..ProxyParams::default()
        };
        assert_eq!(
            render("acct", &no_template),
            Err(Code::BrokerRequestInvalid)
        );
        assert_eq!(render("acct", &ProxyParams::default()).unwrap(), "acct");
    }
}
