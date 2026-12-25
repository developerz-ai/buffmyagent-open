//! SQL sessions in the pool. A session carries its login, so its key carries the role and the
//! secret version: read and write roles never share, and a rotated password opens new sessions.
//! It also carries the dialect, the read-only start option, the place and the pinned addresses.
//!
//! Before reuse a Postgres session runs `DISCARD ALL`; a failed reset drops it. MySQL's reset is
//! `COM_RESET_CONNECTION`, which `sqlx` cannot send: a MySQL session is closed after its call,
//! so it is never reused, while its room still counts against the bounds.

use std::net::IpAddr;

use bma_broker::Refusal;
use bma_broker::pool::{Acquire, Checkout, Pooled, Scoped, SecretVersion};
use bma_canon::SqlParam;
use bma_types::{Code, ConnectionId, ItemId, OrgId};

use super::collect::{Budget, Collected};
use super::mysql::{self, MySession};
use super::pg::{self, PgSession};
use super::target::Session;
use crate::executor::Executor;
use crate::message::{Dialect, ExecRequest};
use crate::pools::{breaker_open, full};

/// A SQL session's key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SqlKey {
    /// The org.
    pub org: OrgId,
    /// The connection.
    pub connection: ConnectionId,
    /// The database role the session logged in as.
    pub role: String,
    /// The secret and its version.
    pub secret: SecretVersion,
    /// The dialect.
    pub dialect: Dialect,
    /// The session started read only.
    pub read_only: bool,
    /// The bound host and port, and the database.
    pub place: String,
    /// The screened addresses.
    pub pin: Vec<IpAddr>,
}

impl Scoped for SqlKey {
    fn org(&self) -> OrgId {
        self.org
    }

    fn connection(&self) -> ConnectionId {
        self.connection
    }

    fn items(&self) -> impl Iterator<Item = ItemId> + '_ {
        std::iter::once(self.secret.item)
    }
}

/// A pooled session.
pub enum SqlConn {
    /// Postgres.
    Pg(PgSession),
    /// MySQL: closed after its call.
    My(MySession),
}

impl Pooled for SqlConn {}

/// One statement.
pub(super) struct Statement<'a> {
    pub dialect: Dialect,
    pub sql: &'a str,
    pub params: &'a [SqlParam],
    pub budget: Budget,
}

/// The session's key.
fn key(
    request: &ExecRequest,
    secret: SecretVersion,
    session: &Session<'_>,
    dialect: Dialect,
) -> SqlKey {
    let place = &session.target.place;
    SqlKey {
        org: request.org,
        connection: request.connection.id,
        role: session.login.user.clone(),
        secret,
        dialect,
        read_only: session.read_only,
        place: place.canonical_url(dialect),
        pin: session.target.addrs.clone(),
    }
}

async fn open(dialect: Dialect, session: &Session<'_>) -> Result<SqlConn, Refusal> {
    Ok(match dialect {
        Dialect::Postgres => SqlConn::Pg(pg::open(session).await?),
        Dialect::Mysql => SqlConn::My(mysql::open(session).await?),
    })
}

/// A failed open that counts against the breaker: the server could not be reached, or it refused
/// the login. One that is tried without end gets the account locked.
fn connect_failure(code: Code) -> bool {
    matches!(
        code,
        Code::SqlConnect | Code::SqlLoginRefused | Code::SqlTimeout | Code::HostTls
    )
}

/// Runs `statement` on a pooled session of `session`'s key: the breaker, then an idle session
/// (reset first) or a new one, then the statement. A session goes back only after a statement
/// that succeeded.
pub(super) async fn run(
    exec: &Executor,
    request: &ExecRequest,
    secret: SecretVersion,
    session: &Session<'_>,
    statement: Statement<'_>,
) -> Result<Collected, Refusal> {
    let pools = &exec.pools;
    let (org, connection) = (request.org, request.connection.id);
    pools
        .breakers
        .admit(org, connection)
        .map_err(|retry| breaker_open(Code::SqlTimeout, retry))?;
    let key = key(request, secret, session, statement.dialect);
    let mut taken = None;
    // A session whose reset failed is dropped and another taken.
    for _ in 0..=pools.sql.bounds().max_per_key {
        let checkout = pools
            .sql
            .acquire(key.clone(), || open(statement.dialect, session))
            .await;
        let mut checkout: Checkout<SqlKey, SqlConn> = match checkout {
            Ok(checkout) => checkout,
            Err(Acquire::Full { retry_after }) => return Err(full(Code::SqlTimeout, retry_after)),
            // Only a connect failure counts: any other refusal tells the breaker nothing (R3-1).
            Err(Acquire::Open(refusal)) => {
                if connect_failure(refusal.code) {
                    pools.breakers.record(org, connection, true);
                }
                return Err(refusal);
            }
        };
        let reset = match &mut checkout.conn {
            _ if !checkout.reused => true,
            SqlConn::Pg(pg) => pg::reset(pg).await,
            SqlConn::My(_) => false,
        };
        if reset {
            taken = Some(checkout);
            break;
        }
    }
    let Some(Checkout {
        lease, mut conn, ..
    }) = taken
    else {
        return Err(Refusal::from(Code::SqlConnect).with_cause("reset"));
    };
    pools.breakers.record(org, connection, false);
    let Statement {
        sql,
        params,
        budget,
        ..
    } = statement;
    // From here the statement may reach the server: its id is never released again.
    bma_broker::sent::mark();
    let outcome = match &mut conn {
        SqlConn::Pg(pg) => pg::run(pg, session, sql, params, budget).await,
        SqlConn::My(my) => mysql::run(my, session, sql, params, budget).await,
    };
    match (outcome.is_ok(), conn) {
        (true, conn @ SqlConn::Pg(_)) => lease.release(conn),
        (true, SqlConn::My(my)) => {
            drop(lease);
            mysql::close(my).await;
        }
        // After an error the session is in no known state: dropped, never reused.
        (false, _) => drop(lease),
    }
    outcome
}
