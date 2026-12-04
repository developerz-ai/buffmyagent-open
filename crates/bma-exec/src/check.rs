//! Step 1 after the strict parse: the shapes serde cannot say, the expiry, the parts other
//! slices own, then the replay record. And the canonical request's context, from the message.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::Refusal;
use bma_canon::RequestContext;
use bma_types::Code;

use crate::executor::Executor;
use crate::message::{ExecRequest, TokenKind};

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

/// Admits a parsed request, or refuses it before anything is resolved or dialed. The id is
/// recorded last, so a request refused here can be corrected and sent again under its id.
pub(crate) fn admit(exec: &Executor, request: &ExecRequest) -> Result<(), Refusal> {
    validate(exec, request)?;
    record(exec, &request.id, request.exp, exec.now())
}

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

/// [`admit`] without the replay record: a batch step answered `needs_decision` is sent again as a
/// single call under the same id.
pub(crate) fn validate(exec: &Executor, request: &ExecRequest) -> Result<(), Refusal> {
    if !is_ulid(&request.id) {
        return Err(invalid("id"));
    }
    if !is_nonce(&request.nonce) {
        return Err(invalid("nonce"));
    }
    if !is_uuid(&request.project.id) {
        return Err(invalid("project"));
    }
    let now = exec.now();
    if request.exp <= now {
        return Err(Code::BrokerRequestExpired.into());
    }
    if let Some(bulk) = &request.bulk {
        crate::bulk::check_shape(bulk)?;
    }
    crate::bulk::refuse_list_proof(request.approval.as_ref())?;
    if request
        .actor
        .grant
        .as_deref()
        .is_some_and(|grant| !is_uuid(grant))
    {
        return Err(invalid("actor"));
    }
    crate::egress::admit(exec, request)?;
    context(request)?;
    Ok(())
}

/// The canonical request's context: who asks, for which project, until when. The actor is the
/// agent when there is one, else the person.
pub(crate) fn context(request: &ExecRequest) -> Result<RequestContext, Refusal> {
    let actor = &request.actor;
    let who = match (&actor.agent, &actor.person, actor.token_kind) {
        (Some(agent), _, _) if is_uuid(agent) => format!("agent:{agent}"),
        (None, Some(person), TokenKind::Client | TokenKind::Api) if is_uuid(person) => {
            format!("user:{person}")
        }
        _ => return Err(invalid("actor")),
    };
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
    })
}
