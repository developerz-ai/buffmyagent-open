//! The `sql` kind (slice 10): one statement against Postgres or MySQL, the password never in the
//! model's hands. Layers, strongest first, each holding alone: the database role (the user's,
//! from `docs/sql-roles.md`), the read-only transaction, the timeouts, then the classifier.
//!
//! [`run`] in order: parse the request, classify and refuse by the connection's mode, resolve the
//! secret, admit the bound place, build the canonical request, the gate and the approval nonce,
//! resolve and screen the address, then run through [`pg`] or [`mysql`] on a session of the pool
//! ([`pool`], slice 19), whose key holds the org, the connection, the role and the secret
//! version, so a session never crosses any of them. A write is looked at before it commits
//! ([`removed`]): what it would remove without saying so is rolled back and answered.
//!
//! Known gap (slice 20): SQL through a proxy. `sqlx` dials its own socket, so a SOCKS5 tunnel
//! needs a connector seam there first; until then `egress::admit` refuses a `sql` call with a
//! proxy (`X_HELPER_UNSUPPORTED`, cause `sql via proxy`) and never sends it direct. See
//! `docs/sql-roles.md`, "Known limits and follow-ups".

mod apart;
mod calls;
mod classify;
mod collect;
mod credential;
mod errors;
pub(crate) mod facts;
#[cfg(test)]
mod fixture;
pub(crate) mod guard;
mod lex;
mod my_look;
mod mysql;
mod mysql_cancel;
mod mysql_codec;
mod mysql_options;
mod params;
mod pg;
mod pg_before;
mod pg_cancel;
mod pg_codec;
mod pg_look;
mod pg_options;
mod pg_questions;
mod pg_settle;
mod pg_touched;
pub mod pool;
mod probe;
#[cfg(test)]
mod read_only_tests;
mod removed;
#[cfg(test)]
mod removes_tests;
mod rows;
mod says;
mod statement;
mod target;
mod time;

use std::time::Instant;

use bma_broker::pool::SecretVersion;
use bma_broker::{Limits, Mode, Refusal};
use bma_canon::SqlParam;
use bma_types::Code;
use serde::Serialize;

pub use classify::{Class, EXPLAIN_PLAN_ONLY, MAX_OBJECTS, classify_call, classify_for};
pub use guard::Tag as CancelTag;
pub use params::{MAX_PARAMS, Param};
pub use probe::{UNSEEN_WARNING, WRITE_WARNING};
pub use rows::{BYTES_HINT, DEFAULT_ROWS, MAX_ROWS, NEXT_HINT, PREVIEW_ROWS};
pub use target::Tls;

use crate::body_encoding::BodyEncoding;
use crate::executor::{Executor, elapsed_ms};
use crate::hooks::GateInput;
use crate::message::{Dialect, ExecRequest, SqlRequest};
use crate::output;
use crate::result::{ExecFlag, ExecResult};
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
    /// It calls a function off the pure list of its dialect: `unknown` (gated) on a write
    /// connection.
    pub calls_functions: bool,
    /// The statements in the text: anything but 1 is `X_SQL_MULTI_STATEMENT` (0 is empty).
    pub statements: usize,
    /// Its text takes something away, whatever its first word: rows, or what holds them. A `write`
    /// or `ddl` statement of these is gated as `destructive`.
    pub removes: bool,
    /// Nobody will be able to say all that goes with it, whatever the login may see: a yes to it has to
    /// cover that too. So the first question says it, and the call carries `"unseen": true` in
    /// `removes`. Else it is refused with `X_SQL_REMOVES`, and somebody is asked a second time.
    pub removes_unseen: bool,
    /// What it does to which table.
    #[serde(skip)]
    pub says: says::Says,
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
    /// The server cannot say what a write removes: on a write connection every write asks first.
    pub removals_unseen: bool,
    /// Advice, such as the role setup link for a read connection whose role can write.
    pub warnings: Vec<String>,
}

/// Classifies one statement as a write connection's gate sees it ([`classify_for`] with
/// [`Mode::Write`]). Pure.
#[must_use]
pub fn classify(dialect: Dialect, sql: &str) -> Classified {
    classify_for(dialect, sql, Mode::Write)
}

/// A call that passed every check before the dial.
struct Prepared {
    sql: SqlRequest,
    class: Class,
    says: says::Says,
    params: Vec<SqlParam>,
    max_rows: usize,
    login: Login,
    target: Target,
    hash: String,
    resolve_ms: u64,
    secret: SecretVersion,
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
        // Step 4: a `read` runs in a read-only transaction on a write connection too.
        read_only: request.connection.scope.mode == Mode::Read || prepared.class == Class::Read,
        look: removed::look(&prepared.sql, prepared.class, &prepared.says),
        until,
        cancels: exec.cancels.tagged(guard::tag_of(request)),
    };
    let (sql, params) = (&prepared.sql.sql, &prepared.params);
    let budget = collect::budget(request, prepared.max_rows);
    let started = Instant::now();
    let statement = pool::Statement {
        dialect: prepared.sql.dialect,
        sql,
        params,
        budget,
    };
    let collected = pool::run(exec, request, prepared.secret, &session, statement).await;
    let hash = Some(prepared.hash.clone());
    let collected = match collected {
        Ok(collected) => collected,
        Err(refusal) => return output::refused(request, &refusal, hash),
    };
    if let Some(removed) = collected.removed {
        return removed::refused(request, &prepared.login.needles, removed, hash);
    }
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

/// Steps 2 to 7b. The refusal, and once the canonical request was built, its hash.
async fn prepare(
    exec: &Executor,
    request: &ExecRequest,
) -> Result<Prepared, (Refusal, Option<String>)> {
    let facts::Built {
        sql,
        class,
        removes,
        says,
        params,
        max_rows,
        resolved,
        resolve_ms,
        login,
        place,
        canonical,
        hash,
    } = facts::build(exec, request).await?;
    let with_hash = |refusal: Refusal| (refusal, Some(hash.clone()));
    let list_hash = crate::bulk::bind(request, &hash).map_err(with_hash)?;
    let gate_class = facts::gate_class(&sql, class, removes, &resolved);
    exec.parts
        .gate
        .check(&GateInput {
            request,
            canonical: &canonical,
            tags: &resolved.tags,
            consent: &request.consent,
            approval: request.approval.as_ref(),
            sql_class: Some(gate_class.as_str()),
            list_hash: list_hash.as_deref(),
            body: None,
            signed_gates: resolved.signed_gates.as_ref(),
            header_names: &[],
            encoding: BodyEncoding::Plain,
        })
        .map_err(with_hash)?;
    crate::hooks::spend_approval(exec, request, Code::SqlTimeout)
        .await
        .map_err(with_hash)?;
    let target = target::screened(exec, place, &resolved.binding)
        .await
        .map_err(with_hash)?;
    let secret = SecretVersion {
        item: resolved.item_id,
        version: resolved.version,
    };
    Ok(Prepared {
        sql,
        class,
        says,
        params,
        max_rows,
        login,
        target,
        hash,
        resolve_ms,
        secret,
    })
}

/// Probes the role of a `sql` connection, in a read-only session. The request's `request` is
/// `{ "dialect": ... }` and nothing else; no statement of the caller's runs.
///
/// # Errors
///
/// The admission, secret, binding and screening refusals, or the connection's.
pub async fn probe(exec: &Executor, request: &ExecRequest) -> Result<ProbeReport, Refusal> {
    probe::checked(exec, request)
        .await
        .map(|(report, _)| report)
}

/// [`probe`], and the TLS the dial used: the weakest of the screened addresses' modes
/// ([`Tls::Loopback`] < [`Tls::Private`] < [`Tls::VerifyFull`]), so a caller reports what was
/// enforced, not what the binding host looks like.
///
/// # Errors
///
/// [`probe`]'s.
pub async fn probe_tls(
    exec: &Executor,
    request: &ExecRequest,
) -> Result<(ProbeReport, Tls), Refusal> {
    probe::checked(exec, request).await
}
