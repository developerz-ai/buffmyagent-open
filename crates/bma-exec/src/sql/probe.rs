//! Step 11, "test connection": what the connection's role may do, read in a read-only session.
//! A read connection whose role can write gets a warning that points at the role setup; it does
//! not block.

use std::time::Instant;

use bma_broker::{Limits, Mode, Refusal};
use bma_types::Code;
use sqlx::{Connection, Row};

use super::ProbeReport;
use super::guard::left;
use super::target::{Session, Tls};
use super::{credential, errors, target};
use super::{my_look, mysql, pg, pg_look};
use crate::executor::Executor;
use crate::message::{Dialect, ExecRequest};
use crate::{check, secret};

/// The probe's `request`: the dialect, and nothing else.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeRequest {
    dialect: Dialect,
}

/// The dialect of a probe's `request` (`{ "dialect": "postgres" }`).
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` for another shape.
pub fn dialect(request: &crate::message::ExecRequest) -> Result<Dialect, Refusal> {
    serde_json::from_value::<ProbeRequest>(request.request.clone())
        .map(|probe| probe.dialect)
        .map_err(|_| Refusal::from(Code::BrokerRequestInvalid).with_cause("dialect"))
}

/// The advice a read connection gets when its role can change anything.
pub const WRITE_WARNING: &str =
    "this read connection's role can write: give it SELECT only (docs/sql-roles.md)";

/// The advice a write connection gets on a server that does not say what a write removed.
pub const UNSEEN_WARNING: &str =
    "this server does not say what a write removes, so every write asks first (docs/sql-roles.md)";

const PG: &str = "SELECT r.rolsuper, \
    r.rolcreatedb OR r.rolcreaterole OR has_database_privilege(current_database(), 'CREATE') \
      OR EXISTS (SELECT 1 FROM pg_namespace n WHERE n.nspname NOT LIKE 'pg\\_%' \
        AND n.nspname <> 'information_schema' AND has_schema_privilege(n.oid, 'CREATE')), \
    EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
      WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') \
        AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
        AND (has_table_privilege(c.oid, 'INSERT') OR has_table_privilege(c.oid, 'UPDATE') \
          OR has_table_privilege(c.oid, 'DELETE') OR has_table_privilege(c.oid, 'TRUNCATE'))), \
    current_setting('server_version'), pg_catalog.version() \
  FROM pg_roles r WHERE r.rolname = current_user";

/// The grantee spelling of `information_schema`: `'user'@'host'`.
const MYSQL: &str = "SELECT \
    EXISTS (SELECT 1 FROM information_schema.USER_PRIVILEGES u WHERE u.GRANTEE = g.grantee \
      AND u.PRIVILEGE_TYPE IN ('SUPER', 'SYSTEM_VARIABLES_ADMIN', 'CREATE USER', 'GRANT OPTION')), \
    EXISTS (SELECT 1 FROM information_schema.USER_PRIVILEGES u WHERE u.GRANTEE = g.grantee \
      AND u.PRIVILEGE_TYPE IN ('CREATE', 'CREATE ROUTINE', 'CREATE VIEW')) \
    OR EXISTS (SELECT 1 FROM information_schema.SCHEMA_PRIVILEGES s WHERE s.GRANTEE = g.grantee \
      AND s.PRIVILEGE_TYPE IN ('CREATE', 'CREATE ROUTINE', 'CREATE VIEW')), \
    EXISTS (SELECT 1 FROM information_schema.USER_PRIVILEGES u WHERE u.GRANTEE = g.grantee \
      AND u.PRIVILEGE_TYPE IN ('INSERT', 'UPDATE', 'DELETE', 'DROP', 'ALTER')) \
    OR EXISTS (SELECT 1 FROM information_schema.SCHEMA_PRIVILEGES s WHERE s.GRANTEE = g.grantee \
      AND s.PRIVILEGE_TYPE IN ('INSERT', 'UPDATE', 'DELETE', 'DROP', 'ALTER')) \
    OR EXISTS (SELECT 1 FROM information_schema.TABLE_PRIVILEGES t WHERE t.GRANTEE = g.grantee \
      AND t.PRIVILEGE_TYPE IN ('INSERT', 'UPDATE', 'DELETE', 'DROP', 'ALTER')), \
    VERSION() \
  FROM (SELECT CONCAT('''', SUBSTRING_INDEX(CURRENT_USER(), '@', 1), '''@''', \
    SUBSTRING_INDEX(CURRENT_USER(), '@', -1), '''') AS grantee) g";

/// The probe of `request` on `exec`: admission, secret, place, screening, then [`run`]. Answers
/// the report and the weakest TLS mode among the screened addresses.
///
/// # Errors
///
/// The admission, secret, binding and screening refusals, or the connection's.
pub(super) async fn checked(
    exec: &Executor,
    request: &ExecRequest,
) -> Result<(ProbeReport, Tls), Refusal> {
    check::admit(exec, request)?;
    let dialect = dialect(request)?;
    let until = Instant::now() + Limits::from(request.limits).deadline;
    let resolved = secret::resolve(exec, request)
        .await?
        .ok_or_else(|| Refusal::from(Code::SecretNotFound).with_cause("sql needs a secret"))?;
    let login = credential::read(&resolved)?;
    let place = target::place(request, &resolved)?;
    let target = target::screened(exec, place, &resolved.binding).await?;
    let tls = weakest(target.addrs.iter().map(|addr| target.tls(*addr)));
    let session = Session {
        target: &target,
        login: &login,
        read_only: true,
        look: None,
        until,
        cancels: exec.cancels.tagged(super::guard::tag_of(request)),
    };
    let read_connection = request.connection.scope.mode == Mode::Read;
    let report = run(dialect, &session, read_connection).await?;
    Ok((report, tls))
}

/// The weakest of `modes`; none (no address) is [`Tls::VerifyFull`], since nothing was dialed.
fn weakest(modes: impl Iterator<Item = Tls>) -> Tls {
    let rank = |tls: &Tls| match tls {
        Tls::Loopback => 0,
        Tls::Private => 1,
        Tls::VerifyFull => 2,
    };
    modes.min_by_key(rank).unwrap_or(Tls::VerifyFull)
}

/// Probes the role of `session` (always opened read-only). `read_connection` adds the warning.
///
/// # Errors
///
/// The connect refusals, the mapped error of the probe query, `X_SQL_TIMEOUT` past the deadline.
pub async fn run(
    dialect: Dialect,
    session: &Session<'_>,
    read_connection: bool,
) -> Result<ProbeReport, Refusal> {
    let read = roles(dialect, session);
    let (is_superuser, can_create, can_write_any, server_version, unseen) =
        tokio::time::timeout(left(session.until) + pg::GRACE, read)
            .await
            .map_err(|_| Refusal::from(Code::SqlTimeout))??;
    let mut warnings = Vec::new();
    if read_connection && (is_superuser || can_create || can_write_any) {
        warnings.push(WRITE_WARNING.to_owned());
    }
    if !read_connection && unseen {
        warnings.push(UNSEEN_WARNING.to_owned());
    }
    Ok(ProbeReport {
        is_superuser,
        can_create,
        can_write_any,
        server_version,
        removals_unseen: unseen,
        warnings,
    })
}

/// The role's facts: superuser, can create, can write any table, server version; and whether the
/// server cannot say what a write removes.
async fn roles(
    dialect: Dialect,
    session: &Session<'_>,
) -> Result<(bool, bool, bool, String, bool), Refusal> {
    let failed = |error: sqlx::Error| errors::statement(&error);
    Ok(match dialect {
        Dialect::Postgres => {
            let (mut connection, _) = pg::connect(session).await?;
            let row = sqlx::query(PG)
                .fetch_one(&mut connection)
                .await
                .map_err(failed)?;
            let version: String = row.try_get(4).map_err(failed)?;
            let unseen = pg_look::cannot_see(&version) || !pg_look::sees(&mut connection).await;
            let _ = connection.close().await;
            (
                row.try_get::<bool, _>(0).map_err(failed)?,
                row.try_get::<bool, _>(1).map_err(failed)?,
                row.try_get::<bool, _>(2).map_err(failed)?,
                row.try_get::<String, _>(3).map_err(failed)?,
                unseen,
            )
        }
        Dialect::Mysql => {
            let (mut connection, _) = mysql::connect(session).await?;
            let row = sqlx::query(MYSQL)
                .fetch_one(&mut connection)
                .await
                .map_err(failed)?;
            let version: String = row.try_get(3).map_err(failed)?;
            let unseen = match my_look::Server::of(&version) {
                my_look::Server::Counts => my_look::counted(&mut connection).await.is_none(),
                my_look::Server::NoCode => false,
                my_look::Server::Unseen => true,
            };
            let _ = connection.close().await;
            (
                row.try_get::<i64, _>(0).map_err(failed)? != 0,
                row.try_get::<i64, _>(1).map_err(failed)? != 0,
                row.try_get::<i64, _>(2).map_err(failed)? != 0,
                version,
                unseen,
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_weakest_mode_is_reported() {
        let all = [Tls::VerifyFull, Tls::Private, Tls::Loopback];
        assert_eq!(weakest(all.into_iter()), Tls::Loopback);
        assert_eq!(weakest(all[..2].iter().copied()), Tls::Private);
        assert_eq!(weakest(std::iter::once(Tls::VerifyFull)), Tls::VerifyFull);
        assert_eq!(weakest(std::iter::empty()), Tls::VerifyFull);
    }
}
