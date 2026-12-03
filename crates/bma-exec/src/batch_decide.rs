//! A batch step whose policy is `resolved` (slice 19): the app's decision depends on values filled
//! in by earlier steps, so the executor answers `needs_decision` with the resolved facts (method,
//! host, path, SQL class, request hash; never a body) and sends nothing. The app decides and
//! sends that step again as a single `exec` under the same id, so a signed approval always binds
//! the resolved request hash. Nothing is recorded here: neither the id nor an approval nonce.

use bma_broker::{Injection, Refusal};
use bma_types::Code;

use crate::batch_message::{Decision, Outcome, StepResult};
use crate::batch_run::refused;
use crate::executor::Executor;
use crate::message::{ExecRequest, Kind};
use crate::result::{ExecResult, ResultMeta};
use crate::{check, http, secret, sql};

/// The facts of `request`, or the refusal it would get before the gate.
pub(crate) async fn decide(
    exec: &Executor,
    request: &ExecRequest,
    id: String,
    tainted: bool,
) -> StepResult {
    if let Err(refusal) = check::validate(exec, request) {
        return refused(&id, &refusal, tainted);
    }
    let facts = match request.connection.kind {
        Kind::Http => http_facts(exec, request).await,
        Kind::Sql => sql_facts(exec, request).await,
        Kind::McpHttp | Kind::CfPublish | Kind::Imap => Err((
            Refusal::from(Code::HelperUnsupported).with_cause("resolved step of this kind"),
            None,
        )),
    };
    match facts {
        Ok(decision) => StepResult {
            id,
            outcome: Outcome::NeedsDecision,
            result: None,
            decision: Some(decision),
            meta: ResultMeta::default(),
            session_tainted: tainted,
        },
        Err((refusal, hash)) => {
            let mut result = ExecResult::refusal(&request.id, &refusal);
            result.request_hash = hash;
            crate::batch_run::done(&id, result, tainted)
        }
    }
}

type Facts = Result<Decision, (Refusal, Option<String>)>;

async fn http_facts(exec: &Executor, request: &ExecRequest) -> Facts {
    let call = http::parse_request(request).map_err(|refusal| (refusal, None))?;
    let built = http::build_with(request, call, || async {
        let resolved = secret::resolve(exec, request).await?;
        if resolved
            .as_ref()
            .is_some_and(|resolved| resolved.inject == Injection::OauthAccessToken)
        {
            return Err(Refusal::from(Code::SecretFormatUnsupported));
        }
        Ok(resolved)
    })
    .await?;
    Ok(Decision {
        method: Some(built.method.to_string()),
        host: built.url.host().to_string(),
        path: Some(built.url.path().to_owned()),
        sql_class: None,
        request_hash: built.hash,
    })
}

async fn sql_facts(exec: &Executor, request: &ExecRequest) -> Facts {
    let built = sql::facts::build(exec, request).await?;
    Ok(Decision {
        method: None,
        host: built.place.url.host().to_string(),
        path: None,
        sql_class: Some(built.class.as_str().to_owned()),
        request_hash: built.hash,
    })
}
