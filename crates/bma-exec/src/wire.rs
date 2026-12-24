//! Reading an [`ExecRequest`] into what the steps use, without an executor: the kind request and
//! its body, the references and sealed items for the resolver, the row binding, and the
//! canonical request. Shared by the native executor and the WebAssembly core (104/23), so both
//! read a message and hash a call the same way.

use std::collections::BTreeMap;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::{Binding, BoundUrl, HostPattern, Refusal, filter_request};
use bma_canon::CanonicalRequest;
use bma_resolve::{Reference, Resolved, SealedItem, SecretRef, VaultKind};
use bma_types::{Code, OrgId};
use bma_vault::ItemAddress;
use bma_vault::hpke::PublicKeyBytes;
use bytes::Bytes;
use http::Method;

use crate::message::{ExecRequest, HttpRequest, Vault, WireItem};

/// The kind's request, strictly, taking `raw` by value: its strings (the base64 body among them)
/// are moved, not copied.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`.
pub fn parse_owned(raw: serde_json::Value) -> Result<HttpRequest, Refusal> {
    serde_json::from_value(raw)
        .map_err(|_| Refusal::from(Code::BrokerRequestInvalid).with_cause("request"))
}

/// Decodes and removes `body_b64`: the base64 text is dropped as soon as it is decoded, so a
/// large body is held once. No body is an empty one.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`, cause `body_b64`.
pub fn take_body(http: &mut HttpRequest) -> Result<Bytes, Refusal> {
    match http.body_b64.take() {
        Some(text) => URL_SAFE_NO_PAD
            .decode(text.as_bytes())
            .map(Bytes::from)
            .map_err(|_| Refusal::from(Code::BrokerRequestInvalid).with_cause("body_b64")),
        None => Ok(Bytes::new()),
    }
}

/// Refuses a body on a safe method (`GET`, `HEAD`, `OPTIONS`): it has no defined meaning, so an
/// upstream may act on it, or read it as the start of the next request on a pooled connection.
/// Checked before the secret is read, for every profile (review round 4, 2), and again after a
/// sealed form's plain placeholders are filled.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`, cause `body_shape`.
pub fn no_body_on_safe(method: &Method, body: &[u8]) -> Result<(), Refusal> {
    if method.is_safe() && !body.is_empty() {
        return Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("body_shape"));
    }
    Ok(())
}

/// A reference's text, parsed, with the sealed item behind it.
///
/// # Errors
///
/// `X_SECRET_REFERENCE_INVALID`.
pub fn secret_ref(text: &str, item: bma_types::ItemId) -> Result<SecretRef, Refusal> {
    let reference = Reference::from_str(text).map_err(Refusal::from)?;
    Ok(SecretRef { reference, item })
}

/// The version of each item a message carries, as the app holds it current.
#[must_use]
pub fn current_of(items: &[WireItem]) -> Vec<(bma_types::ItemId, u64)> {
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
pub fn sealed_items(org: OrgId, items: &[WireItem]) -> Result<Vec<SealedItem>, Refusal> {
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

/// The request headers the resolved secret writes, lowercase: its injection's, or its sealed
/// form's rules'. A caller's copy of one is dropped and never enters the canonical request.
#[must_use]
pub fn reserved_headers(resolved: Option<&Resolved>) -> Vec<String> {
    match resolved {
        None => Vec::new(),
        Some(resolved) => match &resolved.form {
            Some(form) => bma_broker::inject_plan::reserved_headers(&form.rules),
            None => resolved.inject.reserved_headers(),
        },
    }
}

/// Step 6: the canonical request of an `http` call and its hex hash, from what will be sent:
/// the caller's headers after the deny list, without the `reserved` ones the secret writes, and
/// the plain values of a sealed form the call uses (`fields`).
///
/// # Errors
///
/// The header rules' refusal, `X_BROKER_REQUEST_INVALID` for the actor, `X_CANONICAL_INVALID`
/// naming the field.
pub fn canonical_http(
    request: &ExecRequest,
    method: &Method,
    url: &BoundUrl,
    headers: &[(String, String)],
    reserved: &[String],
    body: &[u8],
    fields: BTreeMap<String, String>,
) -> Result<(CanonicalRequest, String), Refusal> {
    let reserved: Vec<&str> = reserved.iter().map(String::as_str).collect();
    let (kept, _) = filter_request(headers, &reserved)?;
    let pairs: Vec<(&str, &str)> = kept
        .iter()
        .filter_map(|(name, value)| Some((name.as_str(), value.to_str().ok()?)))
        .collect();
    let context = crate::check::context(request, fields)?;
    let invalid =
        |fault: bma_canon::Fault| Refusal::from(Code::CanonicalInvalid).with_cause(fault.field());
    let canonical = bma_canon::http_request(&context, method.as_str(), url.as_str(), &pairs, body)
        .map_err(invalid)?;
    let hash = canonical.hash().map_err(invalid)?.to_hex();
    Ok((canonical, hash))
}
