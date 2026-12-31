//! The gate of `mcp.call`: the canonical `MCP` request of the call (`bma_canon::mcp_request`,
//! URL `mcp+https://stdio-<connection>.invalid/<server digest>#<tool>`: the marker host of
//! `stdio_env`, and the server it runs on as [`crate::digest`] states it; every secret in its
//! environment by variable, item and version), checked
//! by the executor's [`GateCheck`](bma_exec::GateCheck) before anything is written to the server
//! (or the server is even started), with the sealed tags of the call's secrets. An approval's
//! nonce is spent once the server is up, right before the write ([`spend`]).
//!
//! [`gate_input`] is the one place a [`GateInput`] is built. The gate reads the call's actor,
//! project and connection off an [`ExecRequest`]; [`exec_request`] states `mcp.call` in that
//! shape. A call has no request id of its own: its id is `mcp:<nonce>` ([`call_id`]), admitted
//! once by [`Executor::admit_call`] (the replay record and, on a helper, the durable ledger and
//! the `exp` ceiling) before the gate, and bound once by an approval, as the nonce itself.
//!
//! The gate's `body` is the `tools/call` message built around [`tool_params`], the very `params`
//! text then written to the server (`Rpc::request` adds only the id), so the tool the gate reads
//! is the tool the server is asked to run.

use std::time::Duration;

use bma_broker::{Refusal, Scope};
use bma_canon::{CanonicalRequest, RequestContext, SecretUse, mcp_request, parse_json_text};
use bma_exec::body_encoding::BodyEncoding;
use bma_exec::check::{canonical_actor, is_nonce, is_uuid};
use bma_exec::message::{Connection, ExecRequest, Kind};
use bma_exec::stdio_env::marker;
use bma_exec::{Executor, GateInput};
use bma_types::{Code, OrgId};
use serde_json::Value;

use crate::message::CallBody;
use crate::rpc::Fault;
use crate::secret_env::EnvInput;

fn invalid(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

/// Who asks ([`canonical_actor`]), for which project, until when.
fn context(
    org: OrgId,
    call: &CallBody,
    secrets: Vec<SecretUse>,
) -> Result<RequestContext, Refusal> {
    let actor = &call.actor;
    let who = canonical_actor(actor)?;
    let run = match &actor.run {
        Some(run) if is_uuid(run) => Some(run.clone()),
        Some(_) => return Err(invalid("actor")),
        None => None,
    };
    if !is_nonce(&call.nonce) {
        return Err(invalid("nonce"));
    }
    if !is_uuid(&call.project.id) {
        return Err(invalid("project"));
    }
    Ok(RequestContext {
        org: org.to_string(),
        project: call.project.id.clone(),
        connection: call.connection.to_string(),
        actor: who,
        run,
        nonce: call.nonce.clone(),
        exp: call.exp,
        secrets,
    })
}

/// The canonical request of `call`, whose server is given `secrets` ([`crate::secret_env::seen`]).
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` for the actor, nonce or project; `X_CANONICAL_INVALID` for a tool
/// name or arguments the canonical form refuses.
pub fn canonical(
    org: OrgId,
    call: &CallBody,
    secrets: Vec<SecretUse>,
) -> Result<CanonicalRequest, Refusal> {
    let context = context(org, call, secrets)?;
    let url = format!(
        "mcp+https://{}/{}#{}",
        marker(call.connection),
        crate::digest::server_digest(&call.server)?,
        call.tool
    );
    let text = serde_json::to_string(&Value::Object(call.arguments.clone()))
        .map_err(|_| invalid("arguments"))?;
    let fault =
        |fault: bma_canon::Fault| Refusal::from(Code::CanonicalInvalid).with_cause(fault.field());
    let arguments = parse_json_text(&text, "arguments").map_err(fault)?;
    Ok(mcp_request(&context, &url, &arguments)
        .map_err(fault)?
        .request)
}

/// `call` as the executor's request shape, for the gate to read: no sealed item, no kind
/// request (the gate reads the canonical request instead).
#[must_use]
pub fn exec_request(org: OrgId, call: &CallBody) -> ExecRequest {
    ExecRequest {
        v: 1,
        id: call_id(call),
        org,
        project: call.project.clone(),
        actor: call.actor.clone(),
        connection: Connection {
            id: call.connection,
            kind: Kind::McpHttp,
            scope: Scope::default(),
            hosts: Vec::new(),
            ports: Vec::new(),
            open: false,
            secret: None,
            s3: None,
            fields: std::collections::BTreeMap::new(),
        },
        items: Vec::new(),
        request: Value::Null,
        limits: call.limits,
        session_tainted: false,
        consent: call.consent,
        approval: call.approval.clone(),
        bulk: None,
        egress: None,
        proxy: None,
        tainted_input: false,
        nonce: call.nonce.clone(),
        exp: call.exp,
    }
}

/// The `params` text of `call`'s `tools/call`, written once: the gate reads it and the server is
/// sent it.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`, cause `arguments`.
pub fn tool_params(call: &CallBody) -> Result<String, Refusal> {
    let params = serde_json::json!({
        "name": call.tool,
        "arguments": Value::Object(call.arguments.clone()),
    });
    serde_json::to_string(&params).map_err(|_| invalid("arguments"))
}

/// The JSON-RPC message the gate reads: `tools/call` with `params` byte for byte.
#[must_use]
pub fn wire_body(params: &str) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{params}}}")
}

/// The id `call` is admitted and gated under: `mcp:<nonce>`. `mcp.call` carries no id of its own;
/// its nonce (16 random bytes, checked before) is unique per call.
#[must_use]
pub fn call_id(call: &CallBody) -> String {
    format!("mcp:{}", call.nonce)
}

/// The gate's view of a call, with the sealed `tags` of its secrets. The only construction site
/// of [`GateInput`] in this crate.
#[must_use]
pub fn gate_input<'a>(
    request: &'a ExecRequest,
    canonical: &'a CanonicalRequest,
    body: &'a [u8],
    tags: &'a [String],
) -> GateInput<'a> {
    GateInput {
        request,
        canonical,
        tags,
        consent: &request.consent,
        approval: request.approval.as_ref(),
        sql_class: None,
        body: Some(body),
        // A bulk call's item list is bound on `http` only (104/18).
        list_hash: None,
        // The helper's secrets are private items: its gate reads its own trust files (104/25).
        signed_gates: None,
        header_names: &[],
        encoding: BodyEncoding::Plain,
    }
}

/// Passes `call` through the executor's gate, with the sealed tags of the secrets its server is
/// given. Its approval is not spent here: [`spend`] does that once the server is up, right
/// before the write, so a busy pool or a failed start never wastes it.
///
/// # Errors
///
/// `X_BROKER_REQUEST_EXPIRED` past `exp`, the canonical form's refusals, a secret that does not
/// resolve (its tags are unknown: the call is refused before the gate), the replay record, the
/// gate's refusal.
pub async fn check(
    exec: &Executor,
    org: OrgId,
    call: &CallBody,
    params: &str,
) -> Result<(), Refusal> {
    if call.exp <= exec.now() {
        return Err(Code::BrokerRequestExpired.into());
    }
    // Who asks and what for, before any secret is opened.
    canonical(org, call, Vec::new())?;
    let input = EnvInput {
        org,
        connector: call.connection,
        entries: &call.server.env,
        items: &call.items,
    };
    let seen = crate::secret_env::seen(exec, &input).await?;
    let canonical = canonical(org, call, seen.uses)?;
    // The call is checked (actor, nonce, project, tool, secrets) before its id is taken, so a
    // refused call can be corrected and sent again; once taken, the same call never runs twice,
    // here or after a restart (the helper's ledger).
    exec.admit_call(&call_id(call), call.exp)?;
    let request = exec_request(org, call);
    let body = wire_body(params);
    exec.parts().gate.check(&gate_input(
        &request,
        &canonical,
        body.as_bytes(),
        &seen.tags,
    ))?;
    Ok(())
}

/// Spends `call`'s approval nonce, if it carries one: after [`check`] and the server's start,
/// before anything is written to it. `left` is what its deadline leaves of its time: an install can
/// take longer than all of it, and a call nobody waits for any more is not written.
///
/// # Errors
///
/// `X_HELPER_TIMEOUT`, cause `deadline`, with no time left; `X_HELPER_APPROVAL_REFUSED` for a spent
/// nonce.
pub fn spend(exec: &Executor, org: OrgId, call: &CallBody, left: Duration) -> Result<(), Refusal> {
    if left.is_zero() {
        return Err(Fault::Timeout.into());
    }
    if call.approval.is_some() {
        exec.parts().approvals.consume(org, &call.nonce, call.exp)?;
    }
    Ok(())
}
