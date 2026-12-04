//! Step 4: the connection's secret, resolved by `bma-resolve` from the sealed items the request
//! carries. Runs on the blocking pool: a vendor source is a child process with a deadline.
//! [`with_resolver`] is the one way this crate runs the resolver (stdio env and the OAuth client
//! secret use it too).

use std::str::FromStr;
use std::time::{Duration, Instant};

use bma_broker::{Binding, HostPattern, Refusal};
use bma_resolve::{
    Cache, Reference, ResolveInput, Resolved, Resolver, SealedItem, SecretControl, SecretRef,
    Source, VaultKind,
};
use bma_types::{Code, OrgId};
use bma_vault::ItemAddress;
use bma_vault::hpke::PublicKeyBytes;

use crate::executor::Executor;
use crate::message::{ExecRequest, Vault, WireItem};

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
    let resolved = with_resolver(exec, move |resolver, cache| {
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
    let (keyring, op, bw, clock) = (
        parts.keyring.clone(),
        parts.op.clone(),
        parts.bw.clone(),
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

/// A reference's text, parsed, with the sealed item behind it.
///
/// # Errors
///
/// `X_SECRET_REFERENCE_INVALID`.
pub(crate) fn secret_ref(text: &str, item: bma_types::ItemId) -> Result<SecretRef, Refusal> {
    let reference = Reference::from_str(text).map_err(Refusal::from)?;
    Ok(SecretRef { reference, item })
}

/// The version of each item a message carries, as the app holds it current.
pub(crate) fn current_of(items: &[WireItem]) -> Vec<(bma_types::ItemId, u64)> {
    items
        .iter()
        .map(|item| (item.item_id, item.version))
        .collect()
}

/// A message's sealed items, in `org`.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` for a private item whose signer key is missing or of the wrong
/// length.
pub(crate) fn sealed_items(org: OrgId, items: &[WireItem]) -> Result<Vec<SealedItem>, Refusal> {
    items.iter().map(|item| sealed(org, item)).collect()
}

fn sealed(org: OrgId, item: &WireItem) -> Result<SealedItem, Refusal> {
    let address = ItemAddress {
        org,
        item: item.item_id,
        version: item.version,
    };
    let ciphertext = item.ciphertext.clone();
    match item.vault {
        // The envelope alone: whatever wrap, signer or signature came with it is dropped here,
        // so nothing downstream can read them.
        Vault::Managed => Ok(SealedItem {
            address,
            vault: VaultKind::Managed,
            ciphertext,
            wrap: Vec::new(),
            signer: [0; bma_vault::format::PUBLIC_KEY_LEN],
            signature: Vec::new(),
        }),
        Vault::Private => {
            let signer: PublicKeyBytes = item
                .signer
                .as_slice()
                .try_into()
                .map_err(|_| Refusal::from(Code::BrokerRequestInvalid).with_cause("items"))?;
            Ok(SealedItem {
                address,
                vault: VaultKind::Private,
                ciphertext,
                wrap: item.wrap.clone(),
                signer,
                signature: item.signature.clone(),
            })
        }
    }
}

/// The binding of a connection without a secret: the row's hosts and ports, never a private
/// address. No hosts admits nothing; an open fetch (plan 109) is not served yet.
///
/// # Errors
///
/// `X_HOST_URL_INVALID` for a row host that is not a pattern, `X_HELPER_UNSUPPORTED` for an
/// open fetch.
pub fn row_binding(request: &ExecRequest) -> Result<Binding, Refusal> {
    let connection = &request.connection;
    if connection.open {
        return Err(Refusal::from(Code::HelperUnsupported).with_cause("open fetch"));
    }
    let hosts = connection
        .hosts
        .iter()
        .map(|host| HostPattern::parse(host))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Binding::new(hosts, connection.ports.clone(), false))
}
