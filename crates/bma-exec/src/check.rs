//! Step 1 after the strict parse: the shapes serde cannot say, the expiry, the parts other
//! slices own, then the replay record. And the canonical request's context, from the message.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_approval::ledger::CLOCK_SKEW;
use bma_broker::Refusal;
use bma_canon::{RequestContext, SecretUse};
use bma_types::Code;

#[cfg(not(target_arch = "wasm32"))]
use crate::executor::Executor;
use serde::Deserialize;

use crate::message::{Actor, ExecRequest, Kind, VERSION};

/// A ULID: 26 characters of upper-case Crockford base32, the first at most `7`.
#[must_use]
pub fn is_ulid(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 26
        && bytes.first().is_some_and(|b| (b'0'..=b'7').contains(b))
        && bytes.iter().all(|b| {
            b.is_ascii_digit()
                || (b.is_ascii_uppercase() && !matches!(b, b'I' | b'L' | b'O' | b'U'))
        })
}

/// 16 bytes as base64url without padding: 22 characters.
#[must_use]
pub fn is_nonce(text: &str) -> bool {
    text.len() == 22
        && URL_SAFE_NO_PAD
            .decode(text.as_bytes())
            .is_ok_and(|bytes| bytes.len() == 16)
}

/// A lowercase hyphenated UUID.
#[must_use]
pub fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(at, b)| match at {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

fn invalid(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

#[cfg(not(target_arch = "wasm32"))]
/// Admits a parsed request, or refuses it before anything is resolved or dialed. The id is
/// recorded last, so a request refused here can be corrected and sent again under its id.
pub(crate) fn admit(exec: &Executor, request: &ExecRequest) -> Result<(), Refusal> {
    validate(exec, request)?;
    record(exec, &request.id, request.exp, exec.now())
}

#[cfg(not(target_arch = "wasm32"))]
/// The replay record, then the host's [`crate::Admission`]: shared by an `exec` and by a call a
/// capability runs through [`Executor::admit_call`].
pub(crate) fn record(exec: &Executor, id: &str, exp: u64, now: u64) -> Result<(), Refusal> {
    exec.seen.record(id, exp, now)?;
    if let Some(admission) = &exec.admission
        && let Err(refusal) = admission.admitted(id, exp)
    {
        // Refused by the admission (a ledger that failed, or a replay it knows of): the id
        // is not taken in memory, so the retry a busy answer asks for is not a replay here.
        exec.seen.forget(id);
        return Err(refusal);
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
/// [`admit`] without the replay record: a batch step answered `needs_decision` is sent again as a
/// single call under the same id.
pub(crate) fn validate(exec: &Executor, request: &ExecRequest) -> Result<(), Refusal> {
    validate_shape(request, exec.now())?;
    crate::capability::admit(exec.parts.broker.profile.capabilities(), request)?;
    crate::egress::admit(exec, request)?;
    context(request, Vec::new())?;
    Ok(())
}

/// The checks of a parsed request that need no executor: the shapes serde cannot say, the
/// expiry at `now` (Unix seconds), the bulk shape and the list proof, the actor's grant and
/// membership. Shared with the
/// WebAssembly core; the actor is read with the canonical request ([`context`]).
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` naming the field, `X_BROKER_REQUEST_EXPIRED`.
pub fn validate_shape(request: &ExecRequest, now: u64) -> Result<(), Refusal> {
    if !is_ulid(&request.id) {
        return Err(invalid("id"));
    }
    if !is_nonce(&request.nonce) {
        return Err(invalid("nonce"));
    }
    if !is_uuid(&request.project.id) {
        return Err(invalid("project"));
    }
    if request.exp <= now {
        return Err(Code::BrokerRequestExpired.into());
    }
    // The store's fields belong to `s3_presign` alone, and that kind needs them.
    if request.connection.s3.is_some() != (request.connection.kind == Kind::S3Presign) {
        return Err(invalid("connection.s3"));
    }
    if let Some(bulk) = &request.bulk {
        crate::bulk::check_shape(bulk)?;
    }
    crate::bulk::refuse_list_proof(request.approval.as_ref())?;
    let actor = &request.actor;
    let mut ids = [&actor.grant, &actor.membership].into_iter().flatten();
    if ids.any(|id| !is_uuid(id)) {
        return Err(invalid("actor"));
    }
    Ok(())
}

/// The furthest `exp` may lie ahead of now, in seconds, where a used approval is remembered on
/// the device: ample for a call and its approval, short enough that the record stays small.
pub const MAX_AHEAD: u64 = 15 * 60;

/// `X_BROKER_REQUEST_INVALID` (cause `exp`) for an `exp` past the ceiling at `now`: [`MAX_AHEAD`]
/// plus `CLOCK_SKEW`, since the cloud's clock may run ahead of this machine's. The helper and the
/// browser core check it.
///
/// # Errors
///
/// As above.
pub fn exp_within_ceiling(exp: u64, now: u64) -> Result<(), Refusal> {
    if exp > now.saturating_add(MAX_AHEAD).saturating_add(CLOCK_SKEW) {
        return Err(invalid("exp"));
    }
    Ok(())
}

/// Who asks, as the canonical request names them: the agent when there is one, else the person.
/// The kind of token does not decide it: an agent token that names no agent is its person's, and
/// a gate reads its kind on its own ([`crate::gate_facts`]).
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`, cause `actor`, for neither, or for an id that is no UUID.
pub fn canonical_actor(actor: &Actor) -> Result<String, Refusal> {
    match (&actor.agent, &actor.person) {
        (Some(agent), _) if is_uuid(agent) => Ok(format!("agent:{agent}")),
        (None, Some(person)) if is_uuid(person) => Ok(format!("user:{person}")),
        _ => Err(invalid("actor")),
    }
}

/// The canonical request's context: who asks ([`canonical_actor`]), for which project, until
/// when. `secrets` is every secret the call uses
/// (`secret_use`).
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`, cause `actor`.
pub fn context(request: &ExecRequest, secrets: Vec<SecretUse>) -> Result<RequestContext, Refusal> {
    let actor = &request.actor;
    let who = canonical_actor(actor)?;
    let run = match &actor.run {
        Some(run) if is_uuid(run) => Some(run.clone()),
        Some(_) => return Err(invalid("actor")),
        None => None,
    };
    Ok(RequestContext {
        org: request.org.to_string(),
        project: request.project.id.clone(),
        connection: request.connection.id.to_string(),
        actor: who,
        run,
        nonce: request.nonce.clone(),
        exp: request.exp,
        secrets,
    })
}

/// The id, when it can be read, for the refusal of a message that does not parse.
#[derive(Deserialize)]
struct Peek {
    v: Option<serde_json::Value>,
    id: Option<serde_json::Value>,
}

/// Strict parse. The version is checked first, so a v2 message with fields v1 does not know is
/// refused as unsupported, not as malformed.
pub fn parse(bytes: &[u8]) -> Result<ExecRequest, (String, Refusal)> {
    let peek: Peek = serde_json::from_slice(bytes)
        .map_err(|_| (String::new(), Refusal::from(Code::BrokerRequestInvalid)))?;
    let id = match peek.id {
        Some(serde_json::Value::String(id)) if is_ulid(&id) => id,
        _ => String::new(),
    };
    if peek.v != Some(serde_json::Value::from(VERSION)) {
        return Err((id, Refusal::from(Code::HelperUnsupported)));
    }
    serde_json::from_slice(bytes).map_err(|error| {
        // The serde message can quote the input; only its category goes out.
        let cause = if error.is_data() { "shape" } else { "syntax" };
        (
            id,
            Refusal::from(Code::BrokerRequestInvalid).with_cause(cause),
        )
    })
}
