//! `db.probe`: the app's "test connection" for a database reached through this helper. The body
//! is an `exec` request whose `request` is `{ "dialect": ... }` (`bma_exec::sql::probe`'s form).
//!
//! In order: strict parse; the enrolment's org; whose call it is (`bma_egress`'s owner and team
//! switch); the target's kind ([`crate::target`]): a `unix:` host is refused here, before any
//! path is looked at, while `bma-exec` dials TCP only; for a connection marked local, the row's
//! host must be one the person marked for it (`bma_egress::hook::local_dial`), else a loopback,
//! private or named target is refused; then `bma_exec::sql::probe_tls` on the executor the
//! daemon lends for the connection, which re-checks the sealed binding and screens the address.
//! The answer: server version, `is_superuser`, `can_create`, `can_write_any`, `removals_unseen`, the
//! TLS mode the dial used (read from the screened address), and for a read connection whose role can write,
//! the warning plus the command that prints a narrower role. It does not block.
//!
//! A request that goes away (the tunnel dropped it, the kill switch) drops the probe: the
//! executor's cancel guard cancels the statement on the server.

use std::sync::Arc;

use bma_capability::{BoxFuture, Capability, Ctx, Json, Refusal};
use bma_exec::ExecRequest;
use bma_exec::message::Dialect;
use bma_types::Code;
use serde_json::Value;

use crate::target::{self, Kind};

/// The `db.probe` capability of one enrolment.
#[derive(Clone, Copy, Debug, Default)]
pub struct DbProbe;

/// The command that prints least-privilege roles for `dialect`.
#[must_use]
pub fn role_command(dialect: Dialect) -> &'static str {
    match dialect {
        Dialect::Postgres => "buffmyagent db role postgres",
        Dialect::Mysql => "buffmyagent db role mysql",
    }
}

/// Everything before the dial: parse, org, owner and switch, target kind.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`, `X_SECRET_NOT_GRANTED`, `X_HELPER_PATH_REFUSED` for a bad
/// `unix:` text, `X_HOST_PRIVATE_ADDRESS` for a host not marked for a marked connection, and
/// `X_HELPER_UNSUPPORTED` for any Unix socket: `bma-exec`'s SQL target dials TCP only.
pub fn prepare(scope: &bma_capability::Scope, body: Json) -> Result<(ExecRequest, Kind), Refusal> {
    let bytes = serde_json::to_vec(&Value::Object(body))
        .map_err(|_| Refusal::from(Code::BrokerRequestInvalid))?;
    let request = bma_exec::parse(&bytes).map_err(|(_, refusal)| refusal)?;
    if request.org != scope.org {
        return Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("org"));
    }
    bma_egress::hook::admit_request(&scope.dirs.enrolment, &request)?;
    let host = request
        .connection
        .hosts
        .first()
        .ok_or_else(|| Refusal::from(Code::SecretBindingMismatch).with_cause("one host"))?;
    let kind = target::kind(host)?;
    if matches!(kind, Kind::Unix(_)) {
        // Nothing is opened or looked up: which paths exist is not the cloud's to learn.
        return Err(Refusal::from(Code::HelperUnsupported)
            .with_cause("a unix socket needs bma-exec's SQL target to dial it"));
    }
    let marks = bma_egress::LocalMarks::load(&scope.dirs.enrolment);
    let lent_local = marks.lends_local(request.connection.id);
    if lent_local
        && !bma_egress::hook::local_dial(&marks, &request)
        && !matches!(kind, Kind::Public(_))
    {
        return Err(Refusal::from(Code::HostPrivateAddress).with_cause("host not marked local"));
    }
    Ok((request, kind))
}

/// Runs the probe; `cancel` stops it.
async fn probe(ctx: &Ctx<'_>, body: Json) -> Result<Json, Refusal> {
    let (request, _kind) = prepare(ctx.scope, body)?;
    let dialect = request
        .request
        .get("dialect")
        .and_then(|value| serde_json::from_value::<Dialect>(value.clone()).ok())
        .ok_or_else(|| Refusal::from(Code::BrokerRequestInvalid).with_cause("dialect"))?;
    let executor = ctx.scope.host()?.executor(request.connection.id);
    let mut cancel = ctx.cancel.clone();
    let (report, tls) = tokio::select! {
        probed = bma_exec::sql::probe_tls(&executor, &request) => probed?,
        () = cancel.cancelled() => return Err(Refusal::from(Code::HelperTimeout).with_cause("cancelled")),
    };
    let mut answer = match serde_json::to_value(&report) {
        Ok(Value::Object(map)) => map,
        _ => return Err(Refusal::from(Code::HelperUnsupported)),
    };
    answer.insert("tls".into(), target::tls_word(tls).into());
    if report
        .warnings
        .iter()
        .any(|warning| warning == bma_exec::sql::WRITE_WARNING)
    {
        answer.insert("role_command".into(), role_command(dialect).into());
    }
    Ok(answer)
}

impl Capability for DbProbe {
    fn handle<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        t: &'a str,
        body: Json,
    ) -> BoxFuture<'a, Result<Json, Refusal>> {
        Box::pin(async move {
            match t {
                "db.probe" => probe(ctx, body).await,
                _ => Err(Refusal::from(Code::HelperUnsupported)),
            }
        })
    }

    fn probe(&self) -> bma_capability::Probe {
        bma_capability::Probe {
            db: vec!["postgres".into(), "mysql".into()],
            ..bma_capability::Probe::default()
        }
    }
}

/// Builds the capability of one enrolment.
///
/// # Errors
///
/// None today; the signature is the registry's.
pub fn build(_scope: &bma_capability::Scope) -> Result<Arc<dyn Capability>, Code> {
    Ok(Arc::new(DbProbe))
}
