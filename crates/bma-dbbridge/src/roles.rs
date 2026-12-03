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
//! | Postgres | its SCRAM-SHA-256 verifier ([`crate::scram`]), which Postgres stores as is | on its own line, after the statements |
//! | MySQL | a placeholder (a verifier for `caching_sha2_password` depends on the server's build) | on its own line, typed in place of the placeholder at the prompt |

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
    "-- The statements hold SCRAM-SHA-256 verifiers only. The passwords, for the connections in\n",
    "-- the app, shown once:\n",
    "-- agent_read:\n{read-plain}\n",
    "-- agent_write:\n{write-plain}\n",
];

const MYSQL: &[&str] = &[
    "-- Run as the server's admin. Replace app with your database; narrow '%' when you can.\n",
    "-- Type each password, from the lines at the end, in place of its placeholder at the prompt.\n",
    "CREATE USER 'agent_read'@'%' IDENTIFIED BY '<agent_read password>';\n",
    "GRANT SELECT ON app.* TO 'agent_read'@'%';\n\n",
    "CREATE USER 'agent_write'@'%' IDENTIFIED BY '<agent_write password>';\n",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON app.* TO 'agent_write'@'%';\n\n",
    "-- Never grant FILE, SUPER, PROCESS, CREATE USER, GRANT OPTION, DROP or ALTER.\n\n",
    "-- The passwords, shown once:\n",
    "-- agent_read:\n{read-plain}\n",
    "-- agent_write:\n{write-plain}\n",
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

/// The statements for `dialect`, each role with its own new password. Shown once: the caller
/// writes the bytes out and drops them.
///
/// # Errors
///
/// No random source.
pub fn statements(dialect: Dialect) -> Result<Zeroizing<String>, Code> {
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
    let mut text = Zeroizing::new(String::with_capacity(CAPACITY));
    for line in lines {
        fill(&mut text, line, &values);
    }
    Ok(text)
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

    #[test]
    fn the_statements_are_the_documented_roles_and_hold_no_password() {
        for (dialect, read_grant) in [
            (
                Dialect::Postgres,
                "GRANT SELECT ON ALL TABLES IN SCHEMA public TO agent_read;",
            ),
            (Dialect::Mysql, "GRANT SELECT ON app.* TO 'agent_read'@'%';"),
        ] {
            let text = statements(dialect).unwrap();
            assert!(text.contains(read_grant));
            assert!(!text.contains('{'), "{dialect:?}: a placeholder was left");
            assert!(!text.contains("SUPERUSER") && !text.contains("GRANT ALL"));
            assert!(text.capacity() == CAPACITY, "the buffer moved");
            // The two passwords: each alone on its line, once, and in no statement.
            let lines: Vec<&str> = text.lines().collect();
            let passwords: Vec<&str> = lines
                .iter()
                .copied()
                .filter(|line| line.len() == 32 && !line.starts_with("--"))
                .collect();
            assert_eq!(passwords.len(), 2, "{dialect:?}");
            assert_ne!(passwords[0], passwords[1]);
            for password in &passwords {
                assert_eq!(text.matches(password).count(), 1, "{dialect:?}");
            }
            if dialect == Dialect::Postgres {
                assert!(text.contains("REVOKE CREATE ON SCHEMA public FROM PUBLIC;"));
                // Each statement's verifier is the one of the password printed for it.
                for (role, password) in ["agent_read", "agent_write"].iter().zip(&passwords) {
                    let at = format!("CREATE ROLE {role} LOGIN PASSWORD '");
                    let line = lines.iter().find(|line| line.starts_with(&at)).unwrap();
                    let verifier = line.trim_start_matches(&at).trim_end_matches("';");
                    let salt = verifier
                        .split('$')
                        .nth(1)
                        .unwrap()
                        .split(':')
                        .nth(1)
                        .unwrap();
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
        assert!(doc.contains("GRANT SELECT ON app.* TO 'agent_read'@'%';"));
    }

    #[test]
    fn fill_leaves_unknown_braces_alone() {
        let mut out = String::new();
        fill(&mut out, "a {x} {y} {", &[("x", "1")]);
        assert_eq!(out, "a 1 {y} {");
    }
}
