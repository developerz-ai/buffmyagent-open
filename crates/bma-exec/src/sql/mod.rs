//! The `sql` kind (slice 10): one statement against Postgres or MySQL, the password never in the
//! model's hands. Layers, strongest first, each holding alone: the database role (the user's,
//! from `docs/sql-roles.md`), the read-only transaction, the timeouts, then the classifier.
//!
//! [`run`] in order: parse the request, classify and refuse by the connection's mode, resolve the
//! secret, admit the bound place, build the canonical request, the gate and the approval nonce,
//! resolve and screen the address, then run through [`pg`] or [`mysql`]. One connection per call,
//! closed at its end: nothing is pooled yet (slice 19 owns pools), so a session never crosses an
//! org, a connection, a role or a secret version.

mod calls;
mod classify;
mod collect;
mod credential;
mod errors;
#[cfg(test)]
mod fixture;
mod guard;
mod lex;
mod mysql;
mod mysql_codec;
mod params;
mod pg;
mod pg_codec;
mod pg_options;
mod probe;
#[cfg(test)]
mod read_only_tests;
mod rows;
mod statement;
mod target;
mod time;

use std::time::Instant;

use bma_broker::{Limits, Mode, Refusal};
use bma_canon::SqlParam;
use bma_types::Code;
use serde::Serialize;

pub use calls::PURE_FUNCTIONS;
pub use classify::{Class, EXPLAIN_PLAN_ONLY, MAX_OBJECTS};
pub use params::{MAX_PARAMS, Param};
pub use probe::WRITE_WARNING;
pub use rows::{BYTES_HINT, DEFAULT_ROWS, MAX_ROWS, NEXT_HINT, PREVIEW_ROWS};

use crate::executor::{Executor, elapsed_ms};
use crate::hooks::GateInput;
use crate::message::{Dialect, ExecRequest, SqlRequest};
use crate::result::{ExecFlag, ExecResult};
use crate::{check, output, secret};
use credential::Login;
use target::{Session, Target};

/// The class of one statement and what it touches (`POST /v1/classify/sql`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Classified {
    /// `read`, `write`, `ddl`, `destructive`, `admin` or `unknown`.
    pub class: String,
    /// The statement keyword, upper case (`SELECT`, `DROP TABLE`).
    pub statement: String,
    /// The objects it names.
    pub objects: Vec<String>,
    /// A `DELETE` or `UPDATE` with no `WHERE`.
    pub unbounded: bool,
    /// It calls a function outside [`PURE_FUNCTIONS`]: `unknown` (gated) on a write connection.
    pub calls_functions: bool,
    /// The statements in the text: anything but 1 is `X_SQL_MULTI_STATEMENT` (0 is empty).
    pub statements: usize,
}

/// What "test connection" reports (`POST /v1/probe/sql`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProbeReport {
    /// The role is a superuser.
    pub is_superuser: bool,
    /// The role can create objects.
    pub can_create: bool,
    /// The role can write any table.
    pub can_write_any: bool,
    /// The server's version text.
    pub server_version: String,
    /// Advice, such as the role setup link for a read connection whose role can write.
    pub warnings: Vec<String>,
}

/// Classifies one statement. Pure.
#[must_use]
pub fn classify(dialect: Dialect, sql: &str) -> Classified {
    classify::classify(dialect, sql)
}

/// A call that passed every check before the dial.
struct Prepared {
    sql: SqlRequest,
    class: Class,
    params: Vec<SqlParam>,
    max_rows: usize,
    login: Login,
    target: Target,
    hash: String,
    resolve_ms: u64,
}

/// Runs a `sql` call.
pub async fn run(exec: &Executor, request: &ExecRequest) -> ExecResult {
    let until = Instant::now() + Limits::from(request.limits).deadline;
    let prepared = match prepare(exec, request).await {
        Ok(prepared) => prepared,
        Err((refusal, hash)) => return output::refused(request, &refusal, hash),
    };
    let session = Session {
        target: &prepared.target,
        login: &prepared.login,
        read_only: request.connection.scope.mode == Mode::Read,
        until,
    };
    let (sql, params) = (&prepared.sql.sql, &prepared.params);
    let budget = collect::budget(request, prepared.max_rows);
    let started = Instant::now();
    let collected = match prepared.sql.dialect {
        Dialect::Postgres => pg::run(&session, sql, params, budget).await,
        Dialect::Mysql => mysql::run(&session, sql, params, budget).await,
    };
    let hash = Some(prepared.hash.clone());
    let collected = match collected {
        Ok(collected) => collected,
        Err(refusal) => return output::refused(request, &refusal, hash),
    };
    let (sql_result, redactions, stored) =
        match rows::finish(exec, request, prepared.class.as_str(), collected) {
            Ok(done) => done,
            Err(refusal) => return output::refused(request, &refusal, hash),
        };
    let mut result = ExecResult::ok(&request.id);
    if !sql_result.columns.is_empty() {
        result.flags.push(ExecFlag::UntrustedContent);
    }
    if redactions > 0 {
        result.flags.push(ExecFlag::Redacted);
    }
    if prepared.target.private {
        result.flags.push(ExecFlag::BindingPrivate);
    }
    result.redactions = redactions;
    result.warnings = prepared
        .login
        .warnings
        .iter()
        .cloned()
        .map(Into::into)
        .collect();
    result.warnings.extend(stored);
    result.sql = Some(sql_result);
    result.request_hash = hash;
    result.timing_ms.resolve = prepared.resolve_ms;
    result.timing_ms.dial = elapsed_ms(started);
    result
}

/// The kind's request, strictly.
fn parse(request: &ExecRequest) -> Result<SqlRequest, Refusal> {
    serde_json::from_value(request.request.clone())
        .map_err(|_| Refusal::from(Code::BrokerRequestInvalid).with_cause("request"))
}

/// Step 4: what the class may do on this connection.
fn admit_class(classified: &Classified, mode: Mode) -> Result<Class, Refusal> {
    if classified.statements > 1 {
        return Err(Code::SqlMultiStatement.into());
    }
    if classified.statements == 0 {
        return Err(Refusal::from(Code::SqlUnparseable).with_cause("empty statement"));
    }
    let mut class = Class::from_name(&classified.class);
    if classified.statement == "COPY" {
        return Err(Refusal::from(Code::SqlDialect).with_cause("COPY needs a stream"));
    }
    // A call the parser cannot see into could write anything: gated on a write connection.
    if mode == Mode::Write && classified.calls_functions && class < Class::Destructive {
        class = Class::Unknown;
    }
    match (mode, class) {
        (Mode::Write, Class::Admin) => Err(Refusal::from(Code::SqlDialect).with_cause(format!(
            "{} is run by the database's owner, not through an agent",
            classified.statement
        ))),
        (Mode::Write, _) | (Mode::Read, Class::Read) => Ok(class),
        (Mode::Read, Class::Unknown) => Err(Code::SqlUnparseable.into()),
        (Mode::Read, _) => Err(Code::SqlReadOnly.into()),
    }
}

/// Steps 2 to 7b. The refusal, and once the canonical request was built, its hash.
async fn prepare(
    exec: &Executor,
    request: &ExecRequest,
) -> Result<Prepared, (Refusal, Option<String>)> {
    let fail = |refusal: Refusal| (refusal, None);
    let sql = parse(request).map_err(fail)?;
    let class = admit_class(
        &classify(sql.dialect, &sql.sql),
        request.connection.scope.mode,
    )
    .map_err(fail)?;
    let max_rows = rows::max_rows(sql.max_rows).map_err(fail)?;
    let params = params::canonical(&sql.params).map_err(fail)?;
    let started = Instant::now();
    let resolved = secret::resolve(exec, request)
        .await
        .map_err(fail)?
        .ok_or_else(|| {
            fail(Refusal::from(Code::SecretNotFound).with_cause("sql needs a secret"))
        })?;
    let resolve_ms = elapsed_ms(started);
    let login = credential::read(&resolved).map_err(fail)?;
    let place = target::place(request, &resolved).map_err(fail)?;
    let invalid = |fault: bma_canon::Fault| {
        fail(Refusal::from(Code::CanonicalInvalid).with_cause(fault.field()))
    };
    let context = check::context(request).map_err(fail)?;
    let canonical = bma_canon::sql_request(
        &context,
        &place.canonical_url(sql.dialect),
        &sql.sql,
        &params,
    )
    .map_err(invalid)?;
    let hash = canonical.hash().map_err(invalid)?.to_hex();
    let with_hash = |refusal: Refusal| (refusal, Some(hash.clone()));
    // An unparsed statement could be a DROP: the gate sees it as destructive.
    let gate_class = match class {
        Class::Unknown => Class::Destructive,
        other => other,
    };
    exec.parts
        .gate
        .check(&GateInput {
            canonical: &canonical,
            tags: &resolved.tags,
            consent: &request.consent,
            approval: request.approval.as_ref(),
            sql_class: Some(gate_class.as_str()),
        })
        .map_err(with_hash)?;
    if request.approval.is_some() {
        exec.parts
            .approvals
            .consume(request.org, &request.nonce, request.exp)
            .map_err(|code| with_hash(code.into()))?;
    }
    let target = target::screened(exec, place, &resolved.binding)
        .await
        .map_err(with_hash)?;
    Ok(Prepared {
        sql,
        class,
        params,
        max_rows,
        login,
        target,
        hash,
        resolve_ms,
    })
}

/// Probes the role of a `sql` connection, in a read-only session. The request's `request`
/// names the dialect; no statement of the caller's runs.
///
/// # Errors
///
/// The admission, secret, binding and screening refusals, or the connection's.
pub async fn probe(exec: &Executor, request: &ExecRequest) -> Result<ProbeReport, Refusal> {
    check::admit(exec, request)?;
    let dialect: Dialect = request
        .request
        .get("dialect")
        .cloned()
        .and_then(|dialect| serde_json::from_value(dialect).ok())
        .ok_or_else(|| Refusal::from(Code::BrokerRequestInvalid).with_cause("dialect"))?;
    let until = Instant::now() + Limits::from(request.limits).deadline;
    let resolved = secret::resolve(exec, request)
        .await?
        .ok_or_else(|| Refusal::from(Code::SecretNotFound).with_cause("sql needs a secret"))?;
    let login = credential::read(&resolved)?;
    let place = target::place(request, &resolved)?;
    let target = target::screened(exec, place, &resolved.binding).await?;
    let session = Session {
        target: &target,
        login: &login,
        read_only: true,
        until,
    };
    probe::run(
        dialect,
        &session,
        request.connection.scope.mode == Mode::Read,
    )
    .await
}
