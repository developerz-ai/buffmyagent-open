//! The managed vault's routes (plan 104 slice 25): thin handlers over `bma-managed`. Each sits
//! behind the bearer and the limits like every `/v1` route, parses its body strictly, runs on the
//! blocking pool (the vault blocks on the key service) and answers HTTP 200 with an outcome, as
//! the OAuth routes do: `status`, then `result` when `ok`, else `code` and `cause`.
//!
//! | Route | Does |
//! |---|---|
//! | `GET /v1/key` | The signed certificate of the entry key a client seals to |
//! | `POST /v1/vault/seal` | An entry becomes an envelope and a candidate key; with `carry`, one more sealed field of the active version |
//! | `POST /v1/vault/display` | The last 4 characters of a sealed form's `token` fields (`vault/display.rs`) |
//! | `POST /v1/vault/test` | One `GET` through a sealed credential, active or candidate (`vault/test.rs`) |
//! | `POST /v1/vault/activate`, `GET /v1/vault/active` | The pointer's swap, and reading it |
//! | `POST /v1/vault/abandon` | Retires a candidate for good, or says it is the active one |
//! | `POST /v1/vault/destroy` | Tombstones secrets, or a whole org and its key, inside a time budget (`vault/destroy.rs`) |
//! | `POST /v1/vault/rotate-org` | A new org key, every data key re-wrapped, inside a time budget, one per org per 5 minutes (`vault/rotate.rs`) |
//! | `POST /v1/vault/regate` | A signed gate change, as a candidate of the next version |
//! | `POST /v1/vault/release` | The value as HPKE ciphertext to a listed extension key |
//! | `POST /v1/vault/sweep` | Deletes what no pointer names any more in one org (the keeper job) |
//!
//! No route answers a value: `release` answers ciphertext only its listed device opens, `display`
//! the last 4 characters of a `token` field of 20 or more, `test` a redacted summary. Without a
//! key service every route answers `X_SECRET_SOURCE_UNAVAILABLE`.

pub mod destroy;
pub mod display;
mod metrics;
pub mod rotate;
pub mod sweep;
pub mod test;
pub mod wire;
pub mod wire_form;

use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::extract::{RawQuery, State};
use axum::response::Response;
use axum::routing::{get, post};
use bma_broker::Refusal;
use bma_managed::{
    Abandoned, ActivateRequest, GateSignature, ManagedVault, Refused, RegateRequest,
    ReleaseRequest, SealForm, SealRequest,
};
use bma_types::{Code, ItemId, OrgId};
use bma_vault::managed::EntryLink;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::http::{ApiError, AppState, read_body_within};
use crate::metrics::NO_KIND;
use crate::outcome::outcome;
use crate::routes::counted;
pub use metrics::metrics_text;
use wire::{
    AbandonBody, ActivateBody, PointerAnswer, RegateBody, ReleaseBody, SealBody, SealedAnswer,
    dk_id,
};

/// The largest body a vault route reads: an entry or an envelope is at most 192 KiB of plaintext.
pub const BODY_MAX: usize = 1024 * 1024;

/// The vault's routes, to merge into the `/v1` router.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/key", get(key))
        .route("/v1/vault/seal", post(seal))
        .route("/v1/vault/activate", post(activate))
        .route("/v1/vault/active", get(active))
        .route("/v1/vault/abandon", post(abandon))
        .route("/v1/vault/destroy", post(destroy::route))
        .route("/v1/vault/rotate-org", post(rotate::route))
        .route("/v1/vault/regate", post(regate))
        .route("/v1/vault/release", post(release))
        .route("/v1/vault/sweep", post(sweep::route))
        .route("/v1/vault/display", post(display::route))
        .route("/v1/vault/test", post(test::route))
}

/// Runs `work` with the vault on the blocking pool.
///
/// # Errors
///
/// `X_SECRET_SOURCE_UNAVAILABLE` without a key service or when the task did not finish, else
/// `work`'s refusal: a vault's [`Code`] becomes one with `?`.
pub(crate) async fn blocking<T, F>(state: &AppState, work: F) -> Result<T, Refusal>
where
    T: Send + 'static,
    F: FnOnce(&ManagedVault) -> Result<T, Refusal> + Send + 'static,
{
    let Some(vault) = state.vault.clone() else {
        return Err(Refusal::from(Code::SecretSourceUnavailable).with_cause("no key service"));
    };
    tokio::task::spawn_blocking(move || work(&vault))
        .await
        .map_err(|_| Refusal::from(Code::SecretSourceUnavailable))?
}

/// A refused seal or regate as the route answers it: the code, and the vault's fixed sentence
/// when it has one. Nothing of the entry is in it.
fn explained(refused: Refused) -> Refusal {
    let refusal = Refusal::from(refused.code);
    match refused.cause {
        Some(cause) => refusal.with_cause(cause),
        None => refusal,
    }
}

/// A `POST` route: the body as `B`, then `work` on the blocking pool, counted and answered.
pub(crate) async fn run<B, T, F>(
    state: &AppState,
    route: &'static str,
    body: Body,
    work: F,
) -> Response
where
    B: DeserializeOwned + Send + 'static,
    T: Serialize + Send + 'static,
    F: FnOnce(&ManagedVault, B) -> Result<T, Code> + Send + 'static,
{
    let work = |vault: &ManagedVault, input: B| work(vault, input).map_err(Refusal::from);
    run_explained(state, route, body, work).await
}

/// [`run`] for a route whose refusal may carry a cause.
async fn run_explained<B, T, F>(
    state: &AppState,
    route: &'static str,
    body: Body,
    work: F,
) -> Response
where
    B: DeserializeOwned + Send + 'static,
    T: Serialize + Send + 'static,
    F: FnOnce(&ManagedVault, B) -> Result<T, Refusal> + Send + 'static,
{
    let started = Instant::now();
    let input: B = match parse(state, body).await {
        Ok(input) => input,
        Err(error) => return counted(state, route, NO_KIND, started, error),
    };
    answer(state, route, started, move |vault| work(vault, input)).await
}

async fn answer<T, F>(state: &AppState, route: &'static str, started: Instant, work: F) -> Response
where
    T: Serialize + Send + 'static,
    F: FnOnce(&ManagedVault) -> Result<T, Refusal> + Send + 'static,
{
    let answered = blocking(state, work).await.and_then(|value| {
        serde_json::to_value(value).map_err(|_| Refusal::from(Code::BrokerRequestInvalid))
    });
    outcome(state, route, NO_KIND, started, answered)
}

/// A body of at most [`BODY_MAX`] as `T`, strictly: the limit is counted as the body arrives,
/// so nothing past 1 MiB is buffered. Only the category of a failure goes out.
pub(crate) async fn parse<T: DeserializeOwned>(
    state: &AppState,
    body: Body,
) -> Result<T, ApiError> {
    let bytes = read_body_within(body, state.body_timeout, BODY_MAX, "over 1 MiB").await?;
    serde_json::from_slice(&bytes)
        .map_err(|error| ApiError::invalid(if error.is_data() { "shape" } else { "syntax" }))
}

/// `GET /v1/key`: `{ certificate, signature }`, the entry key's certificate signed by the
/// offline root. Public material: the app hands it to browsers, native clients check it against
/// the root they have compiled in.
async fn key(State(state): State<Arc<AppState>>) -> Response {
    answer(&state, "key", Instant::now(), |vault| {
        let text = vault.entry_certificate()?;
        serde_json::from_str::<Value>(&text).map_err(|_| Code::SecretEntryKeyStale.into())
    })
    .await
}

/// `POST /v1/vault/seal`.
async fn seal(State(state): State<Arc<AppState>>, body: Body) -> Response {
    run_explained(&state, "vault_seal", body, |vault, input: SealBody| {
        // A request is answered through a link: one without is a body the app built wrong.
        if input.request.is_some() && input.link.is_none() {
            return Err(
                Refusal::from(Code::BrokerRequestInvalid).with_cause("request without link")
            );
        }
        let link = input.link.map(|link| EntryLink {
            link,
            request: input.request,
        });
        let form = SealForm {
            link: link.as_ref(),
            carry: input.carry.as_ref().map(|carry| carry.envelope.as_slice()),
        };
        let request = SealRequest {
            address: input.address.into(),
            key_id: &input.key_id,
            entry: &input.entry,
        };
        let sealed = vault.seal_from(&request, &form).map_err(explained)?;
        Ok(SealedAnswer::of(input.address.version, sealed))
    })
    .await
}

/// `POST /v1/vault/activate`: `{ active: true, pointer }` when the pointer names this candidate
/// now (also on a repeat while it is the active version), `{ active: false }` when the pointer
/// says it lost: another candidate won or a later version is active, the version or `expected`
/// is not the next one, or the candidate was abandoned. Anything else is a refusal, among them
/// `X_SECRET_SOURCE_UNAVAILABLE` when the swap kept losing to writes that changed nothing: the
/// candidate did not lose, and the same call again decides.
async fn activate(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let work = |vault: &ManagedVault, input: ActivateBody| {
        let activated = vault.activate(&ActivateRequest {
            address: input.address.into(),
            dk_id: dk_id(&input.dk_id)?,
            envelope: &input.envelope,
            expected: input.expected,
        });
        match activated {
            Ok(pointer) => Ok(json!({ "active": true, "pointer": PointerAnswer::from(pointer) })),
            Err(Code::SecretVersionConflict) => Ok(json!({ "active": false })),
            Err(code) => Err(code),
        }
    };
    run(&state, "vault_activate", body, work).await
}

/// `POST /v1/vault/abandon`: `{ result }`, `active` when the pointer already names this
/// candidate (the app adopts its row), else `abandoned`: no `activate` naming it succeeds from
/// now on (the app discards its row). Atomic against an `activate` on any replica.
async fn abandon(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let work = |vault: &ManagedVault, input: AbandonBody| {
        let result = match vault.abandon(&input.address.into(), &dk_id(&input.dk_id)?)? {
            Abandoned::Active => "active",
            Abandoned::Abandoned => "abandoned",
        };
        Ok(json!({ "result": result }))
    };
    run(&state, "vault_abandon", body, work).await
}

/// `org=<uuid>&secret=<uuid>`, each exactly once and nothing else.
fn org_and_secret(query: Option<&str>) -> Option<(OrgId, ItemId)> {
    let (mut org, mut secret) = (None, None);
    for pair in query?.split('&') {
        match pair.split_once('=')? {
            ("org", value) if org.is_none() => org = Some(value.parse().ok()?),
            ("secret", value) if secret.is_none() => secret = Some(value.parse().ok()?),
            _ => return None,
        }
    }
    Some((org?, secret?))
}

/// `GET /v1/vault/active?org=&secret=`: `{ pointer }`, null for a secret never activated. For
/// the app's reconcile job: the key store, not the database, says which version is active.
async fn active(State(state): State<Arc<AppState>>, RawQuery(query): RawQuery) -> Response {
    let started = Instant::now();
    let Some((org, secret)) = org_and_secret(query.as_deref()) else {
        let error = ApiError::invalid("query");
        return counted(&state, "vault_active", NO_KIND, started, error);
    };
    answer(&state, "vault_active", started, move |vault| {
        let pointer = vault.active(org, secret)?.map(PointerAnswer::from);
        Ok(json!({ "pointer": pointer }))
    })
    .await
}

/// `POST /v1/vault/regate`: a candidate of the next version, which `activate` makes take effect.
async fn regate(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let work = |vault: &ManagedVault, input: RegateBody| {
        let sealed = vault
            .regate(&RegateRequest {
                address: input.address.into(),
                envelope: &input.envelope,
                statement: &input.statement,
                signature: input.signature.as_ref().map(|signed| GateSignature {
                    signer_spki: &signed.signer_spki,
                    signature: &signed.signature,
                }),
            })
            .map_err(explained)?;
        let next = input.address.version.saturating_add(1);
        Ok(SealedAnswer::of(next, sealed))
    };
    run_explained(&state, "vault_regate", body, work).await
}

/// `POST /v1/vault/release`: `{ ciphertext }`, HPKE to the listed device key, once per call id.
async fn release(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let work = |vault: &ManagedVault, input: ReleaseBody| {
        let ciphertext = vault.release(&ReleaseRequest {
            address: input.address.into(),
            envelope: &input.envelope,
            device_public_key: &input.device_public_key,
            call_id: &input.call_id,
        })?;
        Ok(wire::Ciphertext { ciphertext })
    };
    run(&state, "vault_release", body, work).await
}
