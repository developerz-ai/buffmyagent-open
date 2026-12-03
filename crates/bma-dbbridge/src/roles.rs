//! `buffmyagent db role postgres|mysql`: the least-privilege roles of `docs/sql-roles.md`, with
//! a strong password made here for each, for the person to run themselves as the database's
//! owner. The helper never creates a role. The text goes to stdout once: nothing is logged or
//! stored, and the passwords live in zeroized memory until printed.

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

fn postgres(read: &str, write: &str) -> String {
    format!(
        "-- Run as the database's owner. Replace app and public with your database and schema.\n\
         -- A read connection:\n\
         CREATE ROLE agent_read LOGIN PASSWORD '{read}';\n\
         GRANT CONNECT ON DATABASE app TO agent_read;\n\
         GRANT USAGE ON SCHEMA public TO agent_read;\n\
         GRANT SELECT ON ALL TABLES IN SCHEMA public TO agent_read;\n\
         ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO agent_read;\n\
         ALTER ROLE agent_read SET default_transaction_read_only = on;\n\
         \n\
         -- A write connection, with only the grants it needs:\n\
         CREATE ROLE agent_write LOGIN PASSWORD '{write}';\n\
         GRANT CONNECT ON DATABASE app TO agent_write;\n\
         GRANT USAGE ON SCHEMA public TO agent_write;\n\
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO agent_write;\n\
         GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO agent_write;\n\
         \n\
         -- Never grant CREATE on the schema, TRUNCATE, ownership of a table, pg_read_server_files,\n\
         -- pg_write_server_files, pg_execute_server_program or membership in another role.\n"
    )
}

fn mysql(read: &str, write: &str) -> String {
    format!(
        "-- Run as the server's admin. Replace app with your database; narrow '%' when you can.\n\
         CREATE USER 'agent_read'@'%' IDENTIFIED BY '{read}';\n\
         GRANT SELECT ON app.* TO 'agent_read'@'%';\n\
         \n\
         CREATE USER 'agent_write'@'%' IDENTIFIED BY '{write}';\n\
         GRANT SELECT, INSERT, UPDATE, DELETE ON app.* TO 'agent_write'@'%';\n\
         \n\
         -- Never grant FILE, SUPER, PROCESS, CREATE USER, GRANT OPTION, DROP or ALTER.\n"
    )
}

/// The statements for `dialect`, each role with its own new password. Shown once: the caller
/// prints them and drops them.
///
/// # Errors
///
/// No random source.
pub fn statements(dialect: Dialect) -> Result<Zeroizing<String>, Code> {
    let (read, write) = (password()?, password()?);
    Ok(Zeroizing::new(match dialect {
        Dialect::Postgres => postgres(&read, &write),
        Dialect::Mysql => mysql(&read, &write),
    }))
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
    fn the_statements_are_the_documented_roles_with_two_passwords() {
        for (dialect, read_grant) in [
            (
                Dialect::Postgres,
                "GRANT SELECT ON ALL TABLES IN SCHEMA public TO agent_read;",
            ),
            (Dialect::Mysql, "GRANT SELECT ON app.* TO 'agent_read'@'%';"),
        ] {
            let text = statements(dialect).unwrap();
            assert!(text.contains(read_grant));
            assert!(!text.contains("choose-a-long-password"));
            assert!(!text.contains("SUPERUSER") && !text.contains("GRANT ALL"));
            let quoted: Vec<&str> = text.split('\'').collect();
            let passwords: Vec<&&str> = quoted.iter().filter(|part| part.len() == 32).collect();
            assert_eq!(passwords.len(), 2, "{dialect:?}");
            assert_ne!(passwords[0], passwords[1]);
        }
        // The documented read grant is the one printed.
        let doc = include_str!("../../../docs/sql-roles.md");
        assert!(doc.contains("GRANT SELECT ON ALL TABLES IN SCHEMA public TO agent_read;"));
        assert!(doc.contains("GRANT SELECT ON app.* TO 'agent_read'@'%';"));
    }
}
