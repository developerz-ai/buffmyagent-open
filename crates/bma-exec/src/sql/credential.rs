//! The database login inside a sealed `sql_password` item. The vault's binding has no user
//! field, so the sealed value is the JSON object `{"user": "...", "password": "..."}` (as the
//! `aws_sigv4` value is JSON); any other shape is `X_SECRET_FORMAT_UNSUPPORTED`.
//!
//! A sealed credential form (104/27) names its login with a `sql_login` rule instead: the user
//! name and the database are plain fields of the form, the password a sealed one, and the
//! database must be the one the sealed binding names.
//!
//! This is the one file of the `sql` kind that reads a secret's bytes
//! (`tests/workspace_policy.rs` lists it): the driver takes the password as text, so it is
//! copied once into a zeroized string that lives until the connection is open, and the scrubbing
//! needles are built from it and from the whole value.

#![allow(clippy::disallowed_methods)]

use std::fmt;

use bma_broker::inject_plan::FieldValue;
use bma_broker::{InjectPlan, Injection, MIN_SECRET, Needles, Refusal, SHORT_SECRET, Warning};
use bma_resolve::{Resolved, ResolvedForm};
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

fn unsupported(cause: &'static str) -> Refusal {
    Refusal::from(Code::SecretFormatUnsupported).with_cause(cause)
}

/// A role name: 1 to 256 bytes, no control character. A NUL would end the name early in the
/// login's bytes, and what follows it would be read as the login's next field.
fn is_role(user: &str) -> bool {
    (1..=256).contains(&user.len()) && !user.chars().any(char::is_control)
}

/// The login a sealed form's `sql_login` rule names.
fn read_form(form: &ResolvedForm, database: Option<&str>) -> Result<Login, Refusal> {
    // No one-time code enters a database login: the time is not read.
    let plan = InjectPlan::build(&form.rules, &form.fields, 0)?;
    let login = plan
        .sql_login()
        .ok_or_else(|| unsupported("sql needs a sql_login rule"))?;
    // The role and the database name the session: they are plain fields, never sealed ones.
    let (FieldValue::Agent(user), FieldValue::Agent(named)) = (&login.username, &login.database)
    else {
        return Err(unsupported(
            "sql_login takes a plain user name and database",
        ));
    };
    if !is_role(user) {
        return Err(unsupported("sql_login user"));
    }
    if Some(*named) != database {
        return Err(Code::SecretBindingMismatch.into());
    }
    let password = String::from_utf8(login.password.expose().to_vec())
        .map(Zeroizing::new)
        .map_err(|_| unsupported("sql_login password is not text"))?;
    let (needles, warnings) = plan.needles()?;
    Ok(Login {
        user: (*user).to_owned(),
        password,
        needles,
        warnings,
    })
}

/// The login of `resolved`.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for another injection, a value that is not the JSON object, an
/// empty user or one with a control character, or a form without a usable `sql_login` rule; `X_SECRET_BINDING_MISMATCH` for a
/// form whose database is not the sealed binding's; `X_SECRET_VALUE_INVALID` for a password too
/// short to scrub.
pub fn read(resolved: &Resolved) -> Result<Login, Refusal> {
    if let Some(form) = &resolved.form {
        return read_form(form, resolved.database.as_deref());
    }
    if resolved.inject != Injection::SqlPassword {
        return Err(unsupported("sql needs the sql_password injection"));
    }
    let sealed: Sealed = serde_json::from_slice(resolved.secret.expose())
        .map_err(|_| unsupported("sql_password value is {\"user\", \"password\"}"))?;
    if !is_role(&sealed.user) {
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

#[cfg(test)]
mod tests {
    use bma_broker::inject_plan::Fields;
    use bma_broker::{Binding, HostPattern, SecretBytes};
    use bma_types::ItemId;

    use super::*;

    /// Plain words, built at run time: no literal here reads as a credential.
    fn words() -> Vec<u8> {
        ["made", "up", "plain", "phrase"].join("-").into_bytes()
    }

    /// A form item bound to one database, with `rules` and a sealed `password`.
    fn resolved(rules: &str, sealed_user: bool) -> Resolved {
        let mut fields = Fields::new();
        fields
            .insert_sealed("password", SecretBytes::new(words()))
            .unwrap();
        if sealed_user {
            fields
                .insert_sealed("username", SecretBytes::new(b"app_reader".to_vec()))
                .unwrap();
        } else {
            fields
                .insert_agent("username", "app_reader".to_owned())
                .unwrap();
        }
        fields.insert_agent("database", "app".to_owned()).unwrap();
        Resolved {
            secret: SecretBytes::new(Vec::new()),
            binding: Binding::new(
                vec![HostPattern::parse("db.example.com").unwrap()],
                vec![5432],
                false,
            ),
            database: Some("app".to_owned()),
            inject: Injection::Rules,
            tags: Vec::new(),
            hosts: vec!["db.example.com".to_owned()],
            ports: vec![5432],
            item_id: ItemId::from_u128(7),
            version: 1,
            signed_gates: None,
            extension_keys_sha256: Vec::new(),
            answered_by: 0,
            form: Some(ResolvedForm {
                fields,
                rules: serde_json::from_str(rules).unwrap(),
                plain_names: vec!["database".to_owned(), "username".to_owned()],
                key_ids: Vec::new(),
            }),
            adapter: None,
            sign_in: None,
        }
    }

    const LOGIN: &str = r#"[{"kind":"sql_login","username":"username","password":"password","database":"database"}]"#;

    #[test]
    fn a_forms_sql_login_rule_names_the_login_and_scrubs_the_password() {
        let login = read(&resolved(LOGIN, false)).unwrap();
        assert_eq!(login.user, "app_reader");
        assert_eq!(login.password.as_bytes(), words());
        let echoed = [b"FATAL: ".as_slice(), &words()].concat();
        assert_eq!(login.needles.scrub(&echoed).0, b"FATAL: [redacted]");
        assert!(!format!("{login:?}").contains("phrase"));
    }

    /// The row's value is refused before (`form::admit_plain`), and a single value's here only.
    #[test]
    fn a_user_name_with_a_control_character_is_refused() {
        for user in ["app\0other_db\0", "app\u{1}", "app\u{85}", ""] {
            let mut form = resolved(LOGIN, false);
            let mut fields = Fields::new();
            fields
                .insert_sealed("password", SecretBytes::new(words()))
                .unwrap();
            fields.insert_agent("username", user.to_owned()).unwrap();
            fields.insert_agent("database", "app".to_owned()).unwrap();
            if let Some(form) = &mut form.form {
                form.fields = fields;
            }
            let refused = read(&form).unwrap_err();
            assert_eq!(refused.code, Code::SecretFormatUnsupported, "{user:?}");
            let mut single = resolved(LOGIN, false);
            let value = serde_json::json!({ "user": user, "password": "made-up-plain-phrase" });
            single.form = None;
            single.inject = Injection::SqlPassword;
            single.secret = SecretBytes::new(value.to_string().into_bytes());
            let refused = read(&single).unwrap_err();
            assert_eq!(refused.code, Code::SecretFormatUnsupported, "{user:?}");
        }
    }

    #[test]
    fn a_form_without_a_usable_login_is_refused() {
        // No `sql_login` rule, a sealed user name, and a database other than the sealed one.
        let header = r#"[{"kind":"header","name":"x-key","template":"{{password}}"}]"#;
        let refused = read(&resolved(header, false)).unwrap_err();
        assert_eq!(refused.code, Code::SecretFormatUnsupported);
        let refused = read(&resolved(LOGIN, true)).unwrap_err();
        assert_eq!(refused.code, Code::SecretFormatUnsupported);
        let mut elsewhere = resolved(LOGIN, false);
        elsewhere.database = Some("other".to_owned());
        assert_eq!(
            read(&elsewhere).unwrap_err().code,
            Code::SecretBindingMismatch
        );
    }
}
