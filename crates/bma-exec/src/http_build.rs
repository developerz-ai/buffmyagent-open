//! Steps 2 to 6 of the `http` kind (slice 09): the URL, the scope, the secret, the binding and
//! the canonical request, in that fixed order. The steps themselves are [`crate::call_build`]'s,
//! shared with the WebAssembly core. [`http::prepare_with`](crate::http::prepare_with) runs the
//! gate after them; a batch step whose policy is `resolved` stops here (slice 19).

use std::time::Instant;

use bma_broker::{Limits, Refusal};
use bma_resolve::Resolved;
use bytes::Bytes;

use crate::call_build::{Assembled, Draft, admitted, assemble};
use crate::egress;
use crate::executor::{Executor, elapsed_ms};
use crate::message::{ExecRequest, HttpRequest};

/// A call built through step 6: what it sends and its request hash, before the gate.
pub(crate) struct Built {
    pub call: Assembled,
    pub resolved: Option<Resolved>,
    /// The login of the call's proxy, resolved once: what is approved is what is sent.
    pub login: Option<Resolved>,
    pub resolve_ms: u64,
}

/// Steps 2 to 6. `resolve` runs in step 4's place, after the URL and scope checks and before
/// anything is built with the secret.
pub(crate) async fn build_with<F, Fut>(
    exec: &Executor,
    request: &ExecRequest,
    http: HttpRequest,
    body: Option<Bytes>,
    resolve: F,
) -> Result<Built, Refusal>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Option<Resolved>, Refusal>>,
{
    let limits = Limits::from(request.limits);
    let draft = Draft::read(request, http, body, &limits)?;
    let started = Instant::now();
    let resolved = resolve().await?;
    // Slice 20: only once the target's binding admitted the URL. It goes to the proxy alone.
    admitted(request, &draft, resolved.as_ref())?;
    let login = egress::login(exec, request).await?;
    let resolve_ms = elapsed_ms(started);
    let call = assemble(
        request,
        draft,
        resolved.as_ref(),
        login.as_ref(),
        &limits,
        exec.now(),
    )?;
    Ok(Built {
        call,
        resolved,
        login,
        resolve_ms,
    })
}
