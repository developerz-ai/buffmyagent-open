//! Step 4: the connection's secret, resolved by `bma-resolve` from the sealed items the request
//! carries. Runs on the blocking pool: a vendor source is a child process with a deadline.

use std::str::FromStr;
use std::time::{Duration, Instant};

use bma_broker::{Binding, HostPattern, Refusal};
use bma_resolve::{
    Reference, ResolveInput, Resolved, Resolver, SealedItem, SecretControl, SecretRef, VaultKind,
};
use bma_types::Code;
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
    let items = request
        .items
        .iter()
        .map(|item| sealed(request, item))
        .collect::<Result<Vec<_>, _>>()?;
    let current: Vec<_> = request
        .items
        .iter()
        .map(|item| (item.item_id, item.version))
        .collect();
    let control = SecretControl {
        revoked: spec.revoked,
        expires_at: spec.expires_at,
    };
    let (org, connection_id) = (request.org, request.connection.id);
    let row_hosts = request.connection.hosts.clone();
    let deadline =
        Instant::now() + SOURCE_DEADLINE.min(bma_broker::Limits::from(request.limits).deadline);
    let parts = &exec.parts;
    let (keyring, op, bw, clock) = (
        parts.keyring.clone(),
        parts.op.clone(),
        parts.bw.clone(),
        parts.clock.clone(),
    );
    let cache = exec.cache.clone();
    let run = move || {
        let resolver = Resolver {
            keyring: keyring.as_ref(),
            op: op.as_deref().map(|s| s as &dyn bma_resolve::Source),
            bw: bw.as_deref().map(|s| s as &dyn bma_resolve::Source),
            clock: clock.as_ref(),
        };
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
        let mut cache = cache.lock().map_err(|_| Code::SecretSourceUnavailable)?;
        resolver.resolve(&input, &mut cache)
    };
    let resolved = tokio::task::spawn_blocking(run)
        .await
        .map_err(|_| Refusal::from(Code::SecretSourceUnavailable))??;
    Ok(Some(resolved))
}

fn secret_ref(text: &str, item: bma_types::ItemId) -> Result<SecretRef, Refusal> {
    let reference = Reference::from_str(text).map_err(Refusal::from)?;
    Ok(SecretRef { reference, item })
}

fn sealed(request: &ExecRequest, item: &WireItem) -> Result<SealedItem, Refusal> {
    let signer: PublicKeyBytes = item
        .signer
        .as_slice()
        .try_into()
        .map_err(|_| Refusal::from(Code::BrokerRequestInvalid).with_cause("items"))?;
    Ok(SealedItem {
        address: ItemAddress {
            org: request.org,
            item: item.item_id,
            version: item.version,
        },
        vault: match item.vault {
            Vault::Private => VaultKind::Private,
            Vault::Managed => VaultKind::Managed,
        },
        ciphertext: item.ciphertext.clone(),
        wrap: item.wrap.clone(),
        signer,
        signature: item.signature.clone(),
    })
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
