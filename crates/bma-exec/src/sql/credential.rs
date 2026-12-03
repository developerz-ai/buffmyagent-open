//! The database login inside a sealed `sql_password` item. The vault's binding has no user
//! field, so the sealed value is the JSON object `{"user": "...", "password": "..."}` (as the
//! `aws_sigv4` value is JSON); any other shape is `X_SECRET_FORMAT_UNSUPPORTED`.
//!
//! This is the one file of the `sql` kind that reads a secret's bytes
//! (`tests/workspace_policy.rs` lists it): the driver takes the password as text, so it is
//! copied once into a zeroized string that lives until the connection is open, and the scrubbing
//! needles are built from it and from the whole value.

#![allow(clippy::disallowed_methods)]

use std::fmt;

use bma_broker::{Injection, MIN_SECRET, Needles, Refusal, SHORT_SECRET, Warning};
use bma_resolve::Resolved;
use bma_types::Code;
use serde::Deserialize;
use zeroize::Zeroizing;

/// A login: the user, the password, and the needles that scrub both forms of the secret.
pub struct Login {
    /// The database user. Not secret: it names the role.
    pub user: String,
    /// The password, zeroed on drop.
    pub password: Zeroizing<String>,
    /// The password and the whole sealed value, in every form the redactor knows.
    pub needles: Needles,
    /// A short password's warning.
    pub warnings: Vec<Warning>,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("user", &self.user)
            .field("password", &"[redacted]")
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    user: String,
    password: Zeroizing<String>,
}

/// The login of `resolved`.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for another injection, a value that is not the JSON object or an
/// empty user; `X_SECRET_VALUE_INVALID` for a password too short to scrub.
pub fn read(resolved: &Resolved) -> Result<Login, Refusal> {
    let unsupported =
        |cause: &'static str| Refusal::from(Code::SecretFormatUnsupported).with_cause(cause);
    if resolved.inject != Injection::SqlPassword {
        return Err(unsupported("sql needs the sql_password injection"));
    }
    let sealed: Sealed = serde_json::from_slice(resolved.secret.expose())
        .map_err(|_| unsupported("sql_password value is {\"user\", \"password\"}"))?;
    if sealed.user.is_empty() || sealed.user.len() > 256 {
        return Err(unsupported("sql_password user"));
    }
    if sealed.password.len() < MIN_SECRET {
        return Err(Code::SecretValueInvalid.into());
    }
    let (needles, mut warnings) =
        Needles::build(&[&resolved.secret], &[sealed.password.as_bytes()])
            .map_err(Refusal::from)?;
    if sealed.password.len() < SHORT_SECRET && !warnings.contains(&Warning::ShortSecret) {
        warnings.push(Warning::ShortSecret);
    }
    Ok(Login {
        user: sealed.user,
        password: sealed.password,
        needles,
        warnings,
    })
}
