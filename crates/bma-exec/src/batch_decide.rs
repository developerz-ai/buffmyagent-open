//! A batch step whose policy is `resolved` (slice 19): the app's decision depends on values filled
//! in by earlier steps, so the executor answers `needs_decision` with the resolved facts (method,
//! host, path, SQL class, request hash; never a body) and sends nothing. The app decides and
//! sends that step again as a single `exec` under the same id, so a signed approval always binds
//! the resolved request hash. Nothing is recorded here: neither the id nor an approval nonce.

use bma_broker::{Capability, Injection, Refusal};
use bma_types::Code;

use crate::batch_message::{Decision, Outcome, StepResult};
use crate::batch_run::refused;
use crate::call_build::{Assembled, refuse_token_set};
use crate::executor::Executor;
use crate::mcp_http::PASSED_HEADERS;
use crate::message::{ExecRequest, Kind};
use crate::result::{ExecResult, ResultMeta};
use crate::{check, http, placeholder_ref, secret, sql};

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
        Kind::McpHttp => mcp_facts(exec, request).await,
        Kind::S3Presign | Kind::CfPublish | Kind::Imap => Err((
            Capability::Batches
                .refusal()
                .with_cause("resolved step of this kind"),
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

/// A refusal before the request hash was built.
fn bare(refusal: Refusal) -> (Refusal, Option<String>) {
    (refusal, None)
}

async fn http_facts(exec: &Executor, request: &ExecRequest) -> Facts {
    let call = http::parse_request(request).map_err(bare)?;
    let built = http::build_with(exec, request, call, None, || async {
        let resolved = secret::resolve(exec, request).await?;
        refuse_token_set(resolved.as_ref())?;
        Ok(resolved)
    })
    .await;
    Ok(facts_of(built.map_err(bare)?.call))
}

/// What the app decides an HTTP step on.
fn facts_of(call: Assembled) -> Decision {
    Decision {
        method: Some(call.draft.method.to_string()),
        host: call.draft.url.host().to_string(),
        path: Some(call.draft.url.path().to_owned()),
        sql_class: None,
        removes: false,
        request_hash: call.hash,
    }
}

/// An `mcp_http` exchange's facts: the hash `mcp_http::run` builds, from the same headers (the
/// reference placeholder taken out, only the MCP headers kept) and the same body. A custodied
/// OAuth token is neither read nor refreshed: it is not part of the hash, and a refresh would
/// send. Such a connection is checked against its row's hosts, which the call itself must then
/// find equal to the token set's.
async fn mcp_facts(exec: &Executor, request: &ExecRequest) -> Facts {
    let mut call = http::parse_request(request).map_err(bare)?;
    if !matches!(call.method.as_str(), "POST" | "GET" | "DELETE") {
        return Err(bare(Code::HostMethodNotAllowed.into()));
    }
    // As `mcp_http::run`: decoded once, and only a `POST` carries a body.
    let body = http::take_body(&mut call).map_err(bare)?;
    if call.method != "POST" && !body.is_empty() {
        return Err(bare(
            Refusal::from(Code::BrokerRequestInvalid).with_cause("body_shape"),
        ));
    }
    let placeholder =
        placeholder_ref::take(&request.connection, &mut call.headers, &call.url, &body)
            .map_err(bare)?;
    call.headers
        .retain(|(name, _)| PASSED_HEADERS.contains(&name.to_ascii_lowercase().as_str()));
    let custodied = exec.oauth.is_some()
        && request
            .connection
            .secret
            .as_ref()
            .is_some_and(|spec| crate::oauth::name_of(&spec.reference).is_some());
    let built = http::build_with(exec, request, call, Some(body), || async {
        if custodied {
            return Ok(None);
        }
        let resolved = secret::resolve(exec, request).await?;
        match &resolved {
            Some(resolved) if resolved.inject == Injection::OauthAccessToken => {
                return Err(Refusal::from(Code::SecretFormatUnsupported)
                    .with_cause("oauth token set outside custody"));
            }
            Some(resolved) => placeholder_ref::check(placeholder.as_ref(), resolved)?,
            None if placeholder.is_some() => return Err(Code::SecretReferenceInvalid.into()),
            None => {}
        }
        Ok(resolved)
    })
    .await;
    Ok(facts_of(built.map_err(bare)?.call))
}

async fn sql_facts(exec: &Executor, request: &ExecRequest) -> Facts {
    let built = sql::facts::build(exec, request).await?;
    Ok(Decision {
        method: None,
        host: built.place.url.host().to_string(),
        path: None,
        sql_class: Some(built.class.as_str().to_owned()),
        removes: built.removes || built.sql.removes.is_some(),
        request_hash: built.hash,
    })
}
