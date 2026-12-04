//! `buffmyagent db role postgres|mysql`: the least-privilege roles of `docs/sql-roles.md`, with
//! a strong password made here for each, for the person to run themselves as the database's
//! owner. The helper never creates a role. The text goes to stdout once: nothing is logged or
//! stored, and the text lives in one zeroized buffer, sized up front so it never moves, until
//! the caller writes it out.
//!
//! No password is inside a statement: a statement that fails is written to the server's log,
//! and a client keeps its history.
//!
//! | Dialect | In the statement | The password |
//! |---|---|---|
//! | Postgres | its SCRAM-SHA-256 verifier ([`crate::scram`]), which Postgres stores as is | on stderr |
//! | MySQL | a placeholder that is not valid SQL, and a `<host>` placeholder in every statement, so an unedited run fails statement by statement, `--force` included (a verifier for `caching_sha2_password` depends on the server's build) | on stderr, typed in place of the placeholder |
//!
//! The statements go to stdout and may be piped into `psql` or `mysql`; the passwords go to
//! stderr, so a pipe never sends one to the server.

use bma_exec::message::Dialect;
use bma_types::Code;
use zeroize::Zeroizing;

/// Random bytes per password: 192 bits, 32 base64url characters (no quote, no backslash).
pub const PASSWORD_BYTES: usize = 24;

/// A new password.
///
/// # Errors
///
/// `X_HELPER_KEYSTORE_UNAVAILABLE` when the system has no random source.
pub fn password() -> Result<Zeroizing<String>, Code> {
    use base64::Engine;
    let mut bytes = Zeroizing::new([0u8; PASSWORD_BYTES]);
    getrandom::fill(bytes.as_mut()).map_err(|_| Code::HelperKeystoreUnavailable)?;
    Ok(Zeroizing::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes.as_ref()),
    ))
}

/// The most bytes the text can take: the buffer is made this large, so it is never moved.
const CAPACITY: usize = 8 * 1024;

const PG: &[&str] = &[
    "-- Run as the database's owner. Replace app and public with your database and schema.\n",
    "-- Nobody may create objects in the schema unless granted:\n",
    "REVOKE CREATE ON SCHEMA public FROM PUBLIC;\n\n",
    "-- A read connection:\n",
    "CREATE ROLE agent_read LOGIN PASSWORD '{read}';\n",
    "GRANT CONNECT ON DATABASE app TO agent_read;\n",
    "GRANT USAGE ON SCHEMA public TO agent_read;\n",
    "GRANT SELECT ON ALL TABLES IN SCHEMA public TO agent_read;\n",
    "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO agent_read;\n",
    "ALTER ROLE agent_read SET default_transaction_read_only = on;\n\n",
    "-- A write connection, with only the grants it needs:\n",
    "CREATE ROLE agent_write LOGIN PASSWORD '{write}';\n",
    "GRANT CONNECT ON DATABASE app TO agent_write;\n",
    "GRANT USAGE ON SCHEMA public TO agent_write;\n",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO agent_write;\n",
    "GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO agent_write;\n\n",
    "-- Never grant CREATE on the schema, TRUNCATE, ownership of a table, pg_read_server_files,\n",
    "-- pg_write_server_files, pg_execute_server_program or membership in another role.\n\n",
    "-- The statements hold SCRAM-SHA-256 verifiers only: the passwords went to stderr, once.\n",
];

const MYSQL: &[&str] = &[
    "-- Run as the server's admin. Replace app with your database.\n",
    "-- Not runnable as printed: every statement has a placeholder. Type each password from\n",
    "-- stderr, in quotes, where its placeholder is, and the executor's host in quotes for <host>\n",
    "-- ('%' for any). Unedited, every statement fails, even with --force: no GRANT can create\n",
    "-- a user without a password on a server that still allows that.\n",
    "CREATE USER 'agent_read'@<host> IDENTIFIED BY <agent_read password>;\n",
    "GRANT SELECT ON app.* TO 'agent_read'@<host>;\n\n",
    "CREATE USER 'agent_write'@<host> IDENTIFIED BY <agent_write password>;\n",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON app.* TO 'agent_write'@<host>;\n\n",
    "-- Never grant FILE, SUPER, PROCESS, CREATE USER, GRANT OPTION, DROP or ALTER.\n",
];

/// What goes to stderr, never into a pipe to the database's client.
const PASSWORDS: &[&str] = &[
    "The passwords, shown once and kept nowhere: save each in your vault for its connection.\n",
    "agent_read: {read-plain}\n",
    "agent_write: {write-plain}\n",
];

/// Appends `line` to `out`, its placeholders filled from `values` (name, text).
fn fill(out: &mut String, line: &str, values: &[(&str, &str)]) {
    let mut rest = line;
    while let Some(start) = rest.find('{') {
        let Some(len) = rest[start..].find('}') else {
            break;
        };
        let name = &rest[start + 1..start + len];
        match values.iter().find(|(key, _)| *key == name) {
            Some((_, value)) => {
                out.push_str(&rest[..start]);
                out.push_str(value);
            }
            None => out.push_str(&rest[..=start + len]),
        }
        rest = &rest[start + len + 1..];
    }
    out.push_str(rest);
}

/// What `db role` prints: the statements (stdout: safe to pipe into the database's client) and
/// the passwords (stderr, so a pipe never sends them to the server, whose log keeps a failed
/// statement). Both live in zeroized buffers sized up front.
pub struct Roles {
    /// The statements: Postgres with verifiers, MySQL with placeholders that do not run.
    pub statements: Zeroizing<String>,
    /// The two passwords, one per line.
    pub passwords: Zeroizing<String>,
}

fn filled(lines: &[&str], values: &[(&str, &str)]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(CAPACITY));
    for line in lines {
        fill(&mut text, line, values);
    }
    text
}

/// The roles for `dialect`, each with its own new password. Shown once: the caller writes the
/// bytes out and drops them.
///
/// # Errors
///
/// No random source.
pub fn roles(dialect: Dialect) -> Result<Roles, Code> {
    let (read, write) = (password()?, password()?);
    let (lines, read_in, write_in) = match dialect {
        Dialect::Postgres => (
            PG,
            crate::scram::verifier(read.as_bytes())?,
            crate::scram::verifier(write.as_bytes())?,
        ),
        Dialect::Mysql => (MYSQL, String::new(), String::new()),
    };
    let values = [
        ("read", read_in.as_str()),
        ("write", write_in.as_str()),
        ("read-plain", read.as_str()),
        ("write-plain", write.as_str()),
    ];
    Ok(Roles {
        statements: filled(lines, &values),
        passwords: filled(PASSWORDS, &values),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn every_call_makes_new_strong_passwords() {
        let (a, b) = (password().unwrap(), password().unwrap());
        assert_ne!(*a, *b);
        assert_eq!(a.len(), 32);
        assert!(
            a.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        );
    }

    /// The two passwords of `roles`, from its stderr text.
    fn passwords(roles: &Roles) -> Vec<String> {
        ["agent_read: ", "agent_write: "]
            .iter()
            .map(|at| {
                let line = roles.passwords.lines().find(|l| l.starts_with(at)).unwrap();
                line.trim_start_matches(at).to_owned()
            })
            .collect()
    }

    #[test]
    fn the_statements_are_the_documented_roles_and_hold_no_password() {
        for (dialect, read_grant) in [
            (
                Dialect::Postgres,
                "GRANT SELECT ON ALL TABLES IN SCHEMA public TO agent_read;",
            ),
            (
                Dialect::Mysql,
                "GRANT SELECT ON app.* TO 'agent_read'@<host>;",
            ),
        ] {
            let roles = roles(dialect).unwrap();
            let text = &roles.statements;
            assert!(text.contains(read_grant));
            assert!(!text.contains('{') && !roles.passwords.contains('{'));
            assert!(!text.contains("SUPERUSER") && !text.contains("GRANT ALL"));
            assert!(text.capacity() == CAPACITY, "the buffer moved");
            assert!(roles.passwords.capacity() == CAPACITY, "the buffer moved");
            let passwords = passwords(&roles);
            assert_ne!(passwords[0], passwords[1]);
            for password in &passwords {
                assert_eq!(password.len(), 32);
                assert!(!text.contains(password.as_str()), "{dialect:?}");
            }
            if dialect == Dialect::Mysql {
                // An unedited run fails on the placeholder: no quoted password is published.
                assert!(text.contains("IDENTIFIED BY <agent_read password>;"));
                assert!(!text.contains("IDENTIFIED BY '"));
            }
            if dialect == Dialect::Postgres {
                assert!(text.contains("REVOKE CREATE ON SCHEMA public FROM PUBLIC;"));
                // Each statement's verifier is the one of the password printed for it.
                let lines: Vec<&str> = text.lines().collect();
                for (role, password) in ["agent_read", "agent_write"].iter().zip(&passwords) {
                    let at = format!("CREATE ROLE {role} LOGIN PASSWORD '");
                    let line = lines.iter().find(|line| line.starts_with(&at)).unwrap();
                    let verifier = line.trim_start_matches(&at).trim_end_matches("';");
                    let salt = verifier.split('$').nth(1).unwrap();
                    let salt = salt.split(':').nth(1).unwrap();
                    use base64::Engine;
                    let salt = base64::engine::general_purpose::STANDARD
                        .decode(salt)
                        .unwrap();
                    let again =
                        crate::scram::verifier_with(password.as_bytes(), &salt, 4096).unwrap();
                    assert_eq!(verifier, again);
                }
            }
        }
        // The documented read grant is the one printed.
        let doc = include_str!("../../../docs/sql-roles.md");
        assert!(doc.contains("GRANT SELECT ON ALL TABLES IN SCHEMA public TO agent_read;"));
        assert!(doc.contains("GRANT SELECT ON app.* TO 'agent_read'@<host>;"));
    }

    #[test]
    fn what_goes_to_stdout_is_only_statements_and_comments() {
        for dialect in [Dialect::Postgres, Dialect::Mysql] {
            let roles = roles(dialect).unwrap();
            for line in roles.statements.lines() {
                let ok = line.is_empty() || line.starts_with("--") || line.ends_with(';');
                assert!(ok, "{dialect:?}: piped into a client, this runs: {line}");
            }
        }
    }

    #[test]
    fn fill_leaves_unknown_braces_alone() {
        let mut out = String::new();
        fill(&mut out, "a {x} {y} {", &[("x", "1")]);
        assert_eq!(out, "a 1 {y} {");
    }
}
