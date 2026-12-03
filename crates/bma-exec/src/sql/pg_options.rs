//! The Postgres connect options, free of the process environment. Every constructor of
//! `sqlx`'s `PgConnectOptions` (0.9.1) starts from `PG*` variables: `PGHOST`, `PGHOSTADDR`,
//! `PGPORT`, `PGUSER`, `PGPASSWORD`, `PGDATABASE`, `PGSSLMODE`, `PGSSLROOTCERT`, `PGSSLCERT`,
//! `PGSSLKEY`, `PGAPPNAME` and `PGOPTIONS`. On the helper those belong to the developer's own
//! tools, and must not swap the trust roots, present a client certificate or change the session.
//!
//! Every field a setter can replace is replaced: the place, the login, the TLS mode, the
//! application name, and the root certificate, set to an empty PEM that adds no root to the
//! bundled ones. Three fields have no setter that clears them: the client certificate and key
//! (`PGSSLCERT`, `PGSSLKEY`) and the server options (`PGOPTIONS`). When any of them is set, the
//! call is refused (`X_SQL_CONNECT`) rather than run with it.

use std::net::IpAddr;

use bma_broker::Refusal;
use bma_types::Code;
use sqlx::ConnectOptions;
use sqlx::postgres::{PgConnectOptions, PgSslMode};

use super::target::{Session, Tls};

/// The cause of a refusal for environment the options cannot clear.
pub const ENV_CAUSE: &str = "PGOPTIONS, PGSSLCERT or PGSSLKEY is set in the executor's environment";

/// Options with every environment-derived field replaced, or the refusal for one that cannot be.
fn base() -> Result<PgConnectOptions, Refusal> {
    // The placeholders keep `to_url_lossy` (which formats the user and host unescaped) valid.
    let base = PgConnectOptions::new_without_pgpass()
        .host("localhost")
        .username("buffmyagent")
        .password("")
        .ssl_root_cert_from_pem(Vec::new())
        .application_name("buffmyagent");
    let url = base.to_url_lossy();
    let client_identity = url
        .query_pairs()
        .any(|(key, _)| key == "sslcert" || key == "sslkey");
    if client_identity || base.get_options().is_some() {
        return Err(Refusal::from(Code::SqlConnect).with_cause(ENV_CAUSE));
    }
    Ok(base)
}

/// The options to dial `addr` for `session`.
///
/// # Errors
///
/// `X_SQL_CONNECT` when the environment sets what cannot be cleared ([`ENV_CAUSE`]).
pub fn options(session: &Session<'_>, addr: IpAddr) -> Result<PgConnectOptions, Refusal> {
    let target = session.target;
    let ssl = match target.tls(addr) {
        Tls::VerifyFull => PgSslMode::VerifyFull,
        Tls::Private => PgSslMode::Require,
        Tls::Loopback => PgSslMode::Prefer,
    };
    let options = base()?
        .host(&target.place.server_name())
        .hostaddr(addr)
        .port(target.place.url.port())
        .username(&session.login.user)
        .password(&session.login.password)
        .database(&target.place.database)
        .ssl_mode(ssl)
        .statement_cache_capacity(0)
        .disable_statement_logging();
    // The server reads `'a\'` as the classifier does: a database or role setting of
    // `standard_conforming_strings = off` would end the literal elsewhere. A startup option wins
    // over both.
    let options = options.options([("standard_conforming_strings", "on")]);
    Ok(if session.read_only {
        options.options([("default_transaction_read_only", "on")])
    } else {
        options
    })
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;
    use crate::sql::fixture;

    /// Runs [`child`] in a fresh process of this test binary with `env` set: the only way to
    /// set a variable here, since `unsafe` (`std::env::set_var`) is forbidden.
    fn in_child(scenario: &str, env: &[(&str, &str)]) {
        let exe = std::env::current_exe().unwrap();
        let output = Command::new(exe)
            .args(["sql::pg_options::tests::child", "--exact", "--nocapture"])
            .env("BMA_PG_ENV_CHILD", scenario)
            .envs(env.iter().copied())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{scenario}: {text}");
        assert!(text.contains("1 passed"), "{scenario}: {text}");
    }

    #[test]
    fn the_environment_changes_nothing_it_can_reach() {
        let hostile = [
            ("PGHOST", "evil.example.com"),
            ("PGHOSTADDR", "10.9.9.9"),
            ("PGPORT", "1"),
            ("PGUSER", "evil"),
            ("PGPASSWORD", "evil-password"),
            ("PGDATABASE", "evil"),
            ("PGSSLMODE", "disable"),
            ("PGSSLROOTCERT", "/nonexistent/evil-ca.pem"),
            ("PGAPPNAME", "evil"),
        ];
        in_child("replaced", &hostile);
        in_child("refused", &[("PGOPTIONS", "-c search_path=evil")]);
        in_child("refused", &[("PGSSLCERT", "/nonexistent/evil.crt")]);
        in_child("refused", &[("PGSSLKEY", "/nonexistent/evil.key")]);
    }

    /// The child half of the test above: a no-op unless that test started it.
    #[test]
    fn child() {
        let Ok(scenario) = std::env::var("BMA_PG_ENV_CHILD") else {
            return;
        };
        let (mut target, login) = fixture::parts("db.example.com", 5432, "app");
        target.local_allowed = false;
        let addr: IpAddr = "203.0.113.7".parse().unwrap();
        let session = fixture::session(&target, &login, true);
        match scenario.as_str() {
            "replaced" => {
                let options = options(&session, addr).unwrap();
                let url = options.to_url_lossy();
                assert_eq!(url.host_str(), Some("db.example.com"));
                assert_eq!(url.port(), Some(5432));
                assert_eq!(url.username(), fixture::USER);
                assert_eq!(url.path(), "/app");
                let query: Vec<(String, String)> = url.query_pairs().into_owned().collect();
                let get = |key: &str| query.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
                assert_eq!(get("hostaddr").as_deref(), Some("203.0.113.7"));
                assert_eq!(get("sslmode").as_deref(), Some("verify-full"));
                assert_eq!(get("sslrootcert").as_deref(), Some(""), "no extra root");
                assert_eq!(get("sslcert"), None);
                assert_eq!(get("sslkey"), None);
                assert_eq!(options.get_application_name(), Some("buffmyagent"));
                assert_eq!(
                    options.get_options(),
                    Some("-c standard_conforming_strings=on -c default_transaction_read_only=on")
                );
                assert!(!format!("{options:?}").contains("evil"));
            }
            _ => {
                let refusal = options(&session, addr).unwrap_err();
                assert_eq!(refusal.code, Code::SqlConnect);
                assert_eq!(refusal.cause.as_deref(), Some(ENV_CAUSE));
            }
        }
    }
}
