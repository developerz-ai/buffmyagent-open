//! Steps 2 to 6 of a `sql` call, before the gate: parse, classify, admit the class, resolve, the
//! bound place, the canonical request and its hash. `prepare` runs the gate after it; a batch
//! step whose policy is `resolved` stops here and answers its facts (slice 19).

use std::collections::BTreeSet;
use std::time::Instant;

use bma_broker::{Mode, Refusal};
use bma_canon::{CanonicalRequest, SqlParam};
use bma_resolve::Resolved;
use bma_types::Code;

use super::classify::{Class, classify_call};
use super::credential::{self, Login};
use super::says::Says;
use super::target::{self, Place};
use super::{Classified, params, removed, rows};
use crate::executor::{Executor, elapsed_ms};
use crate::message::{ExecRequest, SqlRequest};
use crate::{check, secret, secret_use};

/// A call built up to its request hash.
pub(crate) struct Built {
    pub sql: SqlRequest,
    pub class: Class,
    /// Its text takes something away.
    pub removes: bool,
    pub says: Says,
    pub params: Vec<SqlParam>,
    pub max_rows: usize,
    pub resolved: Resolved,
    pub resolve_ms: u64,
    pub login: Login,
    pub place: Place,
    pub canonical: CanonicalRequest,
    pub hash: String,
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
    let class = Class::from_name(&classified.class);
    if classified.statement == "COPY" {
        return Err(Refusal::from(Code::SqlDialect).with_cause("COPY needs a stream"));
    }
    match (mode, class) {
        (Mode::Write, Class::Admin) => Err(Refusal::from(Code::SqlDialect)
            .with_cause("an admin statement is run by the database's owner, not through an agent")),
        (Mode::Write, _) | (Mode::Read, Class::Read) => Ok(class),
        (Mode::Read, Class::Unknown) => Err(Code::SqlUnparseable.into()),
        (Mode::Read, _) => Err(Code::SqlReadOnly.into()),
    }
}

/// The class the gate is told for `sql`, which ran as `class`. Under signed gates the statement
/// is classed again by the rules of a write connection, whatever mode the row gives: the row is
/// the app's, and under `read` a `SELECT` that calls a function stays `read`, while the
/// function may do anything the database's read-only transaction does not stop. An unparsed
/// statement could be a `DROP`: the gate sees it as destructive. So it sees one that `removes`, by
/// its text or by what somebody agreed to, whatever its first word.
pub(crate) fn gate_class(
    sql: &SqlRequest,
    class: Class,
    removes: bool,
    resolved: &Resolved,
) -> Class {
    let (class, removes) = if resolved.signed_gates.is_some() {
        classify_call(sql.dialect, &sql.sql, Mode::Write).map_or((Class::Unknown, true), |facts| {
            (Class::from_name(&facts.class), facts.removes)
        })
    } else {
        (class, removes)
    };
    match class {
        Class::Unknown => Class::Destructive,
        Class::Write | Class::Ddl if removes || sql.removes.is_some() => Class::Destructive,
        other => other,
    }
}

/// Steps 2 to 6. The refusal, and once the canonical request was built, its hash.
pub(crate) async fn build(
    exec: &Executor,
    request: &ExecRequest,
) -> Result<Built, (Refusal, Option<String>)> {
    let fail = |refusal: Refusal| (refusal, None);
    let sql = parse(request).map_err(fail)?;
    // The same function `POST /v1/classify/sql` answers with: the two never disagree.
    let mode = request.connection.scope.mode;
    let facts = classify_call(sql.dialect, &sql.sql, mode)
        .map_err(Refusal::from)
        .map_err(fail)?;
    let class = admit_class(&facts, mode).map_err(fail)?;
    let removes = removed::canonical(&sql, class).map_err(fail)?;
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
    // The login, by item and version. The user name and the database of a sealed form's login are
    // the row's plain values: they are named too (no placeholder is filled in a statement).
    let secret = secret_use::connection(&resolved, BTreeSet::new()).map_err(fail)?;
    let context = check::context(request, vec![secret]).map_err(fail)?;
    let canonical = bma_canon::sql_request(
        &context,
        &place.canonical_url(sql.dialect),
        &sql.sql,
        &params,
        removes.as_ref(),
    )
    .map_err(invalid)?;
    let hash = canonical.hash().map_err(invalid)?.to_hex();
    Ok(Built {
        sql,
        class,
        removes: facts.removes,
        says: facts.says,
        params,
        max_rows,
        resolved,
        resolve_ms,
        login,
        place,
        canonical,
        hash,
    })
}
