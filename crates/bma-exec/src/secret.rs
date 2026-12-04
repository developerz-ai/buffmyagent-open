//! Step 4: the connection's secret, resolved by `bma-resolve` from the sealed items the request
//! carries. Runs on the blocking pool: a vendor source is a child process with a deadline.
//! [`with_resolver`] is the one way this crate runs the resolver (stdio env and the OAuth client
//! secret use it too).

use std::time::{Duration, Instant};

use bma_broker::Refusal;
use bma_resolve::{Cache, ResolveInput, Resolved, Resolver, SecretControl, Source};
use bma_types::{Code, OrgId};

use crate::executor::Executor;
use crate::message::{ExecRequest, WireItem};
pub use crate::wire::row_binding;
pub(crate) use crate::wire::{current_of, sealed_items, secret_ref};

/// The longest a vendor source may take, inside the call's own deadline.
pub const SOURCE_DEADLINE: Duration = Duration::from_secs(10);

/// The secret of `request`'s connection, or `None` for a connection without one.
///
/// # Errors
///
/// The resolver's refusal (`X_SECRET_*`, `X_HELPER_REQUIRED`), or `X_BROKER_REQUEST_INVALID`
/// for an item or reference that cannot be read.
pub async fn resolve(exec: &Executor, request: &ExecRequest) -> Result<Option<Resolved>, Refusal> {
    let Some(spec) = request.connection.secret.clone() else {
        // Plain form values belong to a sealed form: without a secret there is none.
        if !request.connection.fields.is_empty() {
            return Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("connection.fields"));
        }
        return Ok(None);
    };
    let reference = secret_ref(&spec.reference, spec.item)?;
    let fallback = spec
        .fallback
        .iter()
        .map(|f| secret_ref(&f.reference, f.item))
        .collect::<Result<Vec<_>, _>>()?;
    let items = sealed_items(request.org, &request.items)?;
    let current = current_of(&request.items);
    let control = SecretControl {
        revoked: spec.revoked,
        expires_at: spec.expires_at,
    };
    let (org, connection_id) = (request.org, request.connection.id);
    let row_hosts = request.connection.hosts.clone();
    let deadline =
        Instant::now() + SOURCE_DEADLINE.min(bma_broker::Limits::from(request.limits).deadline);
    let mut resolved = with_resolver(exec, move |resolver, cache| {
        let input = ResolveInput {
            org,
            connection_id,
            reference: &reference,
            fallback: &fallback,
            control,
            row_hosts: &row_hosts,
            items: &items,
            current: &current,
            deadline,
        };
        Ok(resolver.resolve(&input, cache)?)
    })
    .await?;
    crate::capability::admit_resolved(exec.parts.broker.profile.capabilities(), &resolved)?;
    match &mut resolved.form {
        Some(form) => crate::form::admit_plain(form, &request.connection.fields)?,
        // A single value has no form: a row that carries form values disagrees with it.
        None if !request.connection.fields.is_empty() => {
            return Err(Code::SecretBindingMismatch.into());
        }
        None => {}
    }
    Ok(Some(resolved))
}

/// A sealed reference carried by a message other than an `ExecRequest` (an OAuth client secret,
/// a connection's binding item): its text, item, control fields and sealed items.
pub(crate) struct WireRef<'a> {
    pub reference: &'a str,
    pub item: bma_types::ItemId,
    pub control: SecretControl,
    pub items: &'a [WireItem],
}

/// Resolves `wire` in `org` for `connection`, with no row hosts and no fallback.
///
/// # Errors
///
/// The resolver's refusals, `X_BROKER_REQUEST_INVALID` for an item that cannot be read.
pub(crate) async fn resolve_wire(
    exec: &Executor,
    org: OrgId,
    connection: bma_types::ConnectionId,
    wire: &WireRef<'_>,
) -> Result<Resolved, Refusal> {
    let reference = secret_ref(wire.reference, wire.item)?;
    let items = sealed_items(org, wire.items)?;
    let current = current_of(wire.items);
    let control = wire.control;
    let deadline = Instant::now() + SOURCE_DEADLINE;
    with_resolver(exec, move |resolver, cache| {
        let input = ResolveInput {
            org,
            connection_id: connection,
            reference: &reference,
            fallback: &[],
            control,
            row_hosts: &[],
            items: &items,
            current: &current,
            deadline,
        };
        Ok(resolver.resolve(&input, cache)?)
    })
    .await
}

/// [`resolve_wire`] for a route that runs no gate (a client secret, a proxy's login): a secret
/// under signed gates is refused there, since every call through it that is not provably a read
/// needs a proof and such a route has none to check.
///
/// # Errors
///
/// As [`resolve_wire`], and `X_HELPER_APPROVAL_REFUSED` (`missing`) for a gated secret.
pub(crate) async fn resolve_ungated(
    exec: &Executor,
    org: OrgId,
    connection: bma_types::ConnectionId,
    wire: &WireRef<'_>,
) -> Result<Resolved, Refusal> {
    let resolved = resolve_wire(exec, org, connection, wire).await?;
    if resolved.signed_gates.is_some() {
        return Err(no_proof());
    }
    Ok(resolved)
}

/// What a route that runs no gate answers for a secret under signed gates:
/// `X_HELPER_APPROVAL_REFUSED`, `missing`.
pub(crate) fn no_proof() -> Refusal {
    Refusal::from(Code::HelperApprovalRefused)
        .with_cause("missing")
        .with_meta("reason", "missing")
}

/// Runs `run` on the blocking pool with this executor's resolver and value cache: a vendor
/// source is a child process with a deadline. The cache locks itself only to look up and store,
/// so concurrent calls never wait on each other's vendor fetch.
///
/// # Errors
///
/// `run`'s refusal, or `X_SECRET_SOURCE_UNAVAILABLE` when the blocking task did not finish.
pub(crate) async fn with_resolver<T, F>(exec: &Executor, run: F) -> Result<T, Refusal>
where
    T: Send + 'static,
    F: FnOnce(&Resolver<'_>, &Cache) -> Result<T, Refusal> + Send + 'static,
{
    let parts = &exec.parts;
    // A place without vendor adapters (the extension) never runs one, whatever it was built with.
    let adapters = parts.broker.profile.capabilities().vendor_adapters;
    let (keyring, op, bw, clock) = (
        parts.keyring.clone(),
        parts.op.clone().filter(|_| adapters.admits("op")),
        parts.bw.clone().filter(|_| adapters.admits("bw")),
        parts.clock.clone(),
    );
    let cache = exec.cache.clone();
    let task = move || {
        let resolver = Resolver {
            keyring: keyring.as_ref(),
            op: op.as_deref().map(|s| s as &dyn Source),
            bw: bw.as_deref().map(|s| s as &dyn Source),
            clock: clock.as_ref(),
        };
        run(&resolver, &cache)
    };
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|_| Refusal::from(Code::SecretSourceUnavailable))?
}
