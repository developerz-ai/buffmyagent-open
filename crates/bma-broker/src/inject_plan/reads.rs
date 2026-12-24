//! Which fields a rule reads: what the canonical request must show of the plain ones.

use bma_types::Code;

use super::rule::InjectRule;
use super::template::Template;

impl InjectRule {
    /// Every name the rule reads, sealed, plain or a one-time-code variable. Each kind is listed:
    /// a new one does not compile until it says what it reads.
    ///
    /// # Errors
    ///
    /// `X_SECRET_FORMAT_UNSUPPORTED` for a template that does not parse.
    pub fn reads(&self) -> Result<Vec<String>, Code> {
        let names: Vec<&String> = match self {
            InjectRule::Header { template, .. }
            | InjectRule::Query { template, .. }
            | InjectRule::Path { template, .. }
            | InjectRule::JsonBody { template, .. }
            | InjectRule::FormBody { template, .. } => {
                let template = Template::parse(template)?;
                return Ok(template.vars().map(str::to_owned).collect());
            }
            InjectRule::Basic { username, password } => vec![username, password],
            InjectRule::SqlLogin {
                username,
                password,
                database,
            } => vec![username, password, database],
            InjectRule::Sigv4 {
                access_key_id,
                secret_access_key,
                session_token,
                region: _,
                service: _,
            } => [access_key_id, secret_access_key]
                .into_iter()
                .chain(session_token)
                .collect(),
            InjectRule::Totp { seed, .. } => vec![seed],
        };
        Ok(names.into_iter().cloned().collect())
    }
}
