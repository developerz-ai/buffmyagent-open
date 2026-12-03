//! Step 11, "test connection": what the connection's role may do, read in a read-only session.
//! A read connection whose role can write gets a warning that points at the role setup; it does
//! not block.

use bma_broker::Refusal;
use bma_types::Code;
use sqlx::{Connection, Row};

use super::ProbeReport;
use super::errors;
use super::guard::left;
use super::target::Session;
use super::{mysql, pg};
use crate::message::Dialect;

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

const PG: &str = "SELECT r.rolsuper, \
    r.rolcreatedb OR r.rolcreaterole OR has_database_privilege(current_database(), 'CREATE') \
      OR EXISTS (SELECT 1 FROM pg_namespace n WHERE n.nspname NOT LIKE 'pg\\_%' \
        AND n.nspname <> 'information_schema' AND has_schema_privilege(n.oid, 'CREATE')), \
    EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
      WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') \
        AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
        AND (has_table_privilege(c.oid, 'INSERT') OR has_table_privilege(c.oid, 'UPDATE') \
          OR has_table_privilege(c.oid, 'DELETE') OR has_table_privilege(c.oid, 'TRUNCATE'))), \
    current_setting('server_version') \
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
    let (is_superuser, can_create, can_write_any, server_version) =
        tokio::time::timeout(left(session.until) + pg::GRACE, read)
            .await
            .map_err(|_| Refusal::from(Code::SqlTimeout))??;
    let mut warnings = Vec::new();
    if read_connection && (is_superuser || can_create || can_write_any) {
        warnings.push(WRITE_WARNING.to_owned());
    }
    Ok(ProbeReport {
        is_superuser,
        can_create,
        can_write_any,
        server_version,
        warnings,
    })
}

/// The role's facts: superuser, can create, can write any table, server version.
async fn roles(
    dialect: Dialect,
    session: &Session<'_>,
) -> Result<(bool, bool, bool, String), Refusal> {
    let failed = |error: sqlx::Error| errors::statement(&error);
    let (is_superuser, can_create, can_write_any, server_version) = match dialect {
        Dialect::Postgres => {
            let (mut connection, _) = pg::connect(session).await?;
            let row = sqlx::query(PG)
                .fetch_one(&mut connection)
                .await
                .map_err(failed)?;
            let _ = connection.close().await;
            (
                row.try_get::<bool, _>(0).map_err(failed)?,
                row.try_get::<bool, _>(1).map_err(failed)?,
                row.try_get::<bool, _>(2).map_err(failed)?,
                row.try_get::<String, _>(3).map_err(failed)?,
            )
        }
        Dialect::Mysql => {
            let (mut connection, _) = mysql::connect(session).await?;
            let row = sqlx::query(MYSQL)
                .fetch_one(&mut connection)
                .await
                .map_err(failed)?;
            let _ = connection.close().await;
            (
                row.try_get::<i64, _>(0).map_err(failed)? != 0,
                row.try_get::<i64, _>(1).map_err(failed)? != 0,
                row.try_get::<i64, _>(2).map_err(failed)? != 0,
                row.try_get::<String, _>(3).map_err(failed)?,
            )
        }
    };
    Ok((is_superuser, can_create, can_write_any, server_version))
}
