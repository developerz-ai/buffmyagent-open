//! Item list binding of a bulk call (slice 19). Each item's [`ExecRequest`] carries
//! `bulk: { hashes, index }`: the request hashes of every item, in order, and its own place. The
//! executor checks that its own request hash is `hashes[index]`, then hands
//! `bma_canon::list_hash(hashes)` to the gate.
//!
//! The approval statement that signs a list hash is `106`'s to define. Until its bytes and
//! vectors exist an executor refuses any proof that claims to cover a list, so every approval is
//! one request's. A high-risk or `payments` rule is never satisfied by a list proof even then:
//! the gate reads `GateInput::list_hash` to refuse it.

use bma_broker::Refusal;
use bma_canon::{RequestHash, list_hash};
use bma_types::Code;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use crate::message::ExecRequest;

/// The most items a bulk call lists: 1,000, the background ceiling of the contract.
pub const MAX_ITEMS: usize = 1000;

/// The keys a proof that covers a list would carry. Any of them refuses the proof.
pub const LIST_PROOF_KEYS: [&str; 3] = ["list_hash", "items", "hashes"];

/// `ExecRequest.bulk`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Bulk {
    /// The request hash of every item, lowercase hex, in item order.
    #[schemars(length(min = 1, max = 1000))]
    pub hashes: Vec<String>,
    /// This call's place in `hashes`, from 0.
    pub index: u64,
}

fn invalid(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

fn parse_hash(hex_text: &str) -> Option<RequestHash> {
    if hex_text.len() != 64 || hex_text.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let bytes: [u8; 32] = hex::decode(hex_text).ok()?.try_into().ok()?;
    Some(RequestHash::from_bytes(bytes))
}

/// The list's shape, at admission: 1 to [`MAX_ITEMS`] hashes of 64 lowercase hex characters and
/// an index inside them.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` with cause `bulk`.
pub fn check_shape(bulk: &Bulk) -> Result<(), Refusal> {
    let fits = !bulk.hashes.is_empty()
        && bulk.hashes.len() <= MAX_ITEMS
        && usize::try_from(bulk.index).is_ok_and(|index| index < bulk.hashes.len())
        && bulk.hashes.iter().all(|hash| parse_hash(hash).is_some());
    if fits { Ok(()) } else { Err(invalid("bulk")) }
}

/// Refuses an approval that claims to cover a list: its bytes are not defined yet (`106`).
///
/// # Errors
///
/// `X_HELPER_APPROVAL_REFUSED` with cause `list approval`.
pub fn refuse_list_proof(approval: Option<&Value>) -> Result<(), Refusal> {
    let claims_list = approval
        .and_then(Value::as_object)
        .is_some_and(|proof| LIST_PROOF_KEYS.iter().any(|key| proof.contains_key(*key)));
    if claims_list {
        return Err(Refusal::from(Code::HelperApprovalRefused).with_cause("list approval"));
    }
    Ok(())
}

/// Binds a call to its list: its own request hash (`own`, hex) must be `hashes[index]`. Answers
/// the list hash for the gate, or `None` for a call that is not a bulk item.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` with cause `bulk hash` when the item is not at its index, `bulk`
/// for a malformed list.
pub fn bind(request: &ExecRequest, own: &str) -> Result<Option<String>, Refusal> {
    let Some(bulk) = &request.bulk else {
        return Ok(None);
    };
    let hashes = bulk
        .hashes
        .iter()
        .map(|hash| parse_hash(hash))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| invalid("bulk"))?;
    let own = parse_hash(own).ok_or_else(|| invalid("bulk"))?;
    let at = usize::try_from(bulk.index)
        .ok()
        .and_then(|index| hashes.get(index))
        .ok_or_else(|| invalid("bulk"))?;
    // RequestHash compares in constant time.
    if *at != own {
        return Err(invalid("bulk hash"));
    }
    Ok(Some(list_hash(&hashes).to_hex()))
}
