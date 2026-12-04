//! Cloud KMS: `encrypt` and `decrypt` on the root key. The version that wrapped is the
//! `cryptoKeyVersions/<n>` the encrypt answer names; decrypt finds it in the ciphertext itself.
//! The current version is learned the same way, from the encrypt of a fixed probe: the broker's
//! identity may encrypt and decrypt, nothing else on the key.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::Method;
use serde::Deserialize;
use zeroize::Zeroizing;

use super::GcpKeyService;
use super::http::{HttpRequest, failure};
use crate::error::KeyError;
use crate::types::{RootVersion, Wrapped};

const PROBE: &[u8] = b"bma-keysvc/probe";

#[derive(Deserialize)]
struct EncryptAnswer {
    name: String,
    ciphertext: String,
}

#[derive(Deserialize)]
struct DecryptAnswer {
    plaintext: Zeroizing<String>,
}

fn call(service: &GcpKeyService, verb: &str, body: serde_json::Value) -> Result<Vec<u8>, KeyError> {
    let body = Zeroizing::new(serde_json::to_vec(&body).map_err(|_| KeyError::Invalid)?);
    let answer = service.send(HttpRequest {
        method: Method::POST,
        url: format!(
            "https://cloudkms.googleapis.com/v1/{}:{verb}",
            service.key_path
        ),
        content_type: Some("application/json"),
        body: body.to_vec(),
        bearer: None,
    })?;
    match answer.status {
        200 => Ok(answer.body),
        status => Err(failure(status)),
    }
}

/// Wraps under the key's primary version.
pub(super) fn encrypt(
    service: &GcpKeyService,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Wrapped, KeyError> {
    let plaintext = Zeroizing::new(STANDARD.encode(plaintext));
    let body = serde_json::json!({
        "plaintext": plaintext.as_str(),
        "additionalAuthenticatedData": STANDARD.encode(aad),
    });
    let raw = call(service, "encrypt", body)?;
    let answer: EncryptAnswer = serde_json::from_slice(&raw).map_err(|_| KeyError::Invalid)?;
    let version = answer
        .name
        .strip_prefix(&service.key_path)
        .and_then(|rest| rest.strip_prefix("/cryptoKeyVersions/"))
        .and_then(|n| n.parse::<u32>().ok())
        .ok_or(KeyError::Invalid)?;
    let bytes = STANDARD
        .decode(answer.ciphertext)
        .map_err(|_| KeyError::Invalid)?;
    Ok(Wrapped {
        root_version: RootVersion(version),
        bytes,
    })
}

/// Unwraps. A wrong additional data or ciphertext answers 400 there: [`KeyError::Invalid`].
pub(super) fn decrypt(
    service: &GcpKeyService,
    wrapped: &Wrapped,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let body = serde_json::json!({
        "ciphertext": STANDARD.encode(&wrapped.bytes),
        "additionalAuthenticatedData": STANDARD.encode(aad),
    });
    let raw = Zeroizing::new(call(service, "decrypt", body)?);
    let answer: DecryptAnswer = serde_json::from_slice(&raw).map_err(|_| KeyError::Invalid)?;
    STANDARD
        .decode(answer.plaintext.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| KeyError::Invalid)
}

/// The primary version, from the encrypt of a fixed probe.
pub(super) fn current(service: &GcpKeyService) -> Result<RootVersion, KeyError> {
    encrypt(service, PROBE, PROBE).map(|wrapped| wrapped.root_version)
}
