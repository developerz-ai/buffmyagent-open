//! `POST /v1/vault/test` (plan 104 slice 27, point 12): one harmless read through a sealed
//! credential, so a person sees that the key works before the agent carries on.
//!
//! The body is `{ "call": <ExecRequest v1> }`, built by the app as for `/v1/exec`, and kept
//! narrow here: kind `http`, method `GET`, a URL with a path and nothing else, no headers, no
//! body, exactly one managed item which is the connection's secret, no fallback, proxy, egress,
//! bulk or approval. It runs through the executor every call runs through (the sealed binding,
//! the rules, the gate, the redactor, the caps), with one difference: its keyring also opens the
//! candidate of the next version, for this one item, so a value can be tested before the app
//! activates it. No other route's executor has that keyring.
//!
//! The answer is `{ status, summary }`: the upstream's status code and the first 200 characters
//! of the redacted body, control characters as spaces.

use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use bma_broker::{BoundUrl, Refusal};
use bma_exec::message::Vault;
use bma_exec::{BodyResult, ExecRequest, ExecResult, Kind, Status};
use bma_managed::ManagedVault;
use bma_resolve::{Keyring, Opened, SealedItem, VaultKind};
use bma_types::Code;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::http::AppState;
use crate::metrics::NO_KIND;
use crate::outcome::outcome;
use crate::routes::counted;

/// The most characters of the answer's `summary`.
pub const SUMMARY_CHARS: usize = 200;
/// The most response bytes a test reads: enough for a summary, answered inline.
pub const TEST_RESPONSE_MAX: u64 = 64 * 1024;

/// `POST /v1/vault/test`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestBody {
    /// The call to make, an `ExecRequest` v1.
    pub call: Value,
}

/// Opens the one item under test, active or candidate, and nothing else.
struct TestKeyring {
    vault: Arc<ManagedVault>,
    item: bma_vault::ItemAddress,
}

impl Keyring for TestKeyring {
    fn open(&self, item: &SealedItem) -> Result<Opened, Code> {
        match item.vault {
            VaultKind::Private => Err(Code::HelperRequired),
            VaultKind::Managed if item.address == self.item => self.vault.open_for_test(item),
            VaultKind::Managed => Err(Code::SecretRevoked),
        }
    }
}

fn invalid(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

/// Refuses a call that is not a test: anything but one `GET` of a path through one managed item.
/// Answers that item's address.
fn narrow(request: &ExecRequest) -> Result<bma_vault::ItemAddress, Refusal> {
    let plain = request.connection.kind == Kind::Http
        && request.proxy.is_none()
        && request.egress.is_none()
        && request.bulk.is_none()
        && request.approval.is_none();
    if !plain {
        return Err(invalid(
            "a test is one http call: no proxy, egress, bulk or approval",
        ));
    }
    let item = match request.items.as_slice() {
        [item] if item.vault == Vault::Managed => item,
        _ => return Err(invalid("a test carries exactly one managed item")),
    };
    let own = request
        .connection
        .secret
        .as_ref()
        .is_some_and(|secret| secret.item == item.item_id && secret.fallback.is_empty());
    if !own {
        return Err(invalid(
            "the item under test is the connection's secret, with no fallback",
        ));
    }
    let http = bma_exec::http::parse_request(request)?;
    let bare = http.method == "GET" && http.headers.is_empty() && http.body_b64.is_none();
    let path_only = BoundUrl::parse(&http.url).is_ok_and(|url| url.query().is_none());
    if !(bare && path_only) {
        return Err(invalid(
            "a test is a GET of a path: no query, headers or body",
        ));
    }
    Ok(bma_vault::ItemAddress {
        org: request.org,
        item: item.item_id,
        version: item.version,
    })
}

/// The first [`SUMMARY_CHARS`] characters of a redacted body, control characters as spaces.
fn summary(body: &[u8]) -> String {
    String::from_utf8_lossy(body)
        .chars()
        .take(SUMMARY_CHARS)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// An inline body as the executor answers it: base64url.
#[derive(Deserialize)]
#[serde(transparent)]
struct Inline(#[serde(with = "bma_exec::schema::b64")] Vec<u8>);

/// The route's answer for an executor's result, a refusal with the facts it had.
fn answer_of(result: ExecResult) -> Result<Value, Refusal> {
    if result.status != Status::Ok {
        let mut refusal = Refusal::from(result.code.unwrap_or(Code::BrokerRequestInvalid));
        refusal.meta = result.meta.pairs();
        return Err(match result.cause {
            Some(cause) => refusal.with_cause(cause),
            None => refusal,
        });
    }
    let body = match result.body {
        Some(BodyResult::Inline { inline_b64 }) => {
            serde_json::from_value::<Inline>(Value::String(inline_b64))
                .map_or_else(|_| Vec::new(), |inline| inline.0)
        }
        _ => Vec::new(),
    };
    let status = result.http.map_or(0, |head| head.status);
    Ok(json!({ "status": status, "summary": summary(&body) }))
}

/// `POST /v1/vault/test`.
pub async fn route(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let started = Instant::now();
    let input: TestBody = match super::parse(&state, body).await {
        Ok(input) => input,
        Err(error) => return counted(&state, "vault_test", NO_KIND, started, error),
    };
    let answered = run(&state, &input.call).await;
    outcome(&state, "vault_test", NO_KIND, started, answered)
}

async fn run(state: &AppState, call: &Value) -> Result<Value, Refusal> {
    let Some(vault) = state.vault.clone() else {
        return Err(Refusal::from(Code::SecretSourceUnavailable).with_cause("no key service"));
    };
    let bytes = serde_json::to_vec(call).map_err(|_| invalid("call"))?;
    let mut request = bma_exec::parse(&bytes).map_err(|(_, refusal)| refusal)?;
    let item = narrow(&request)?;
    request.limits.max_response_bytes = Some(TEST_RESPONSE_MAX);
    request.limits.inline_bytes = Some(TEST_RESPONSE_MAX);
    let exec = state
        .exec
        .with_keyring(Arc::new(TestKeyring { vault, item }));
    answer_of(exec.run(request).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_summary_is_200_characters_of_one_line() {
        let body = format!("line one\nline two\t{}", "x".repeat(400));
        let text = summary(body.as_bytes());
        assert_eq!(text.chars().count(), SUMMARY_CHARS);
        assert!(text.starts_with("line one line two x"));
        assert!(!text.contains('\n'));
    }
}
