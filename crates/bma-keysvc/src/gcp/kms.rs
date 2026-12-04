//! Cloud KMS: `encrypt` and `decrypt` on the root key. The version that wrapped is the
//! `cryptoKeyVersions/<n>` the encrypt answer names; decrypt finds it in the ciphertext itself.
//! The current version is learned the same way, from the encrypt of a fixed probe: the broker's
//! identity may encrypt and decrypt, nothing else on the key.
//!
//! Every request carries the CRC32C of what it sends, and every answer's is checked: corruption
//! between the key service and this process is [`KeyError::Unavailable`] (retry), never bytes
//! stored that would not unwrap. Request bodies are written straight into a buffer wiped on drop.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::Method;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::GcpKeyService;
use super::crc32c::crc32c;
use super::http::{HttpRequest, failure};
use crate::error::KeyError;
use crate::types::{RootVersion, Wrapped};

const PROBE: &[u8] = b"bma-keysvc/probe";

/// An int64 as the JSON API writes it: a string, or a number.
#[derive(Deserialize)]
#[serde(untagged)]
enum Int {
    Text(String),
    Number(u64),
}

impl Int {
    fn is(&self, crc: u32) -> bool {
        match self {
            Int::Text(text) => text.parse::<u64>().ok() == Some(u64::from(crc)),
            Int::Number(n) => *n == u64::from(crc),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EncryptRequest<'a> {
    plaintext: &'a str,
    additional_authenticated_data: &'a str,
    plaintext_crc32c: String,
    additional_authenticated_data_crc32c: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptAnswer {
    name: String,
    ciphertext: String,
    ciphertext_crc32c: Option<Int>,
    #[serde(default)]
    verified_plaintext_crc32c: bool,
    #[serde(default)]
    verified_additional_authenticated_data_crc32c: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DecryptRequest<'a> {
    ciphertext: &'a str,
    additional_authenticated_data: &'a str,
    ciphertext_crc32c: String,
    additional_authenticated_data_crc32c: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecryptAnswer {
    plaintext: Zeroizing<String>,
    plaintext_crc32c: Option<Int>,
}

/// `body` as JSON in a buffer reserved up front, so no growth leaves a copy behind.
fn json(body: &impl Serialize, room: usize) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let mut out = Zeroizing::new(Vec::with_capacity(room));
    serde_json::to_writer(&mut *out, body).map_err(|_| KeyError::Invalid)?;
    Ok(out)
}

fn call(
    service: &GcpKeyService,
    verb: &str,
    body: impl Fn() -> Result<Zeroizing<Vec<u8>>, KeyError>,
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let url = format!(
        "https://cloudkms.googleapis.com/v1/{}:{verb}",
        service.key_path
    );
    let answer = service.send(|| {
        Ok(HttpRequest {
            method: Method::POST,
            url: url.clone(),
            content_type: Some("application/json"),
            body: body()?,
            bearer: None,
        })
    })?;
    match answer.status {
        200 => Ok(answer.body),
        status => Err(failure(status)),
    }
}

/// The version an encrypt answer names: the number after the last `/cryptoKeyVersions/`, under
/// a key whose name ends with this key ring and key. The project may come back as its number.
fn version_of(service: &GcpKeyService, name: &str) -> Result<u32, KeyError> {
    let (key, version) = name
        .rsplit_once("/cryptoKeyVersions/")
        .ok_or(KeyError::Invalid)?;
    if !key.starts_with("projects/") || !key.ends_with(&service.key_suffix) {
        return Err(KeyError::Invalid);
    }
    if version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit()) {
        return Err(KeyError::Invalid);
    }
    version.parse().map_err(|_| KeyError::Invalid)
}

/// Wraps under the key's primary version.
pub(super) fn encrypt(
    service: &GcpKeyService,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Wrapped, KeyError> {
    let encoded = Zeroizing::new(STANDARD.encode(plaintext));
    let aad_text = STANDARD.encode(aad);
    let body = || {
        let request = EncryptRequest {
            plaintext: &encoded,
            additional_authenticated_data: &aad_text,
            plaintext_crc32c: crc32c(plaintext).to_string(),
            additional_authenticated_data_crc32c: crc32c(aad).to_string(),
        };
        json(&request, encoded.len() + aad_text.len() + 192)
    };
    let raw = call(service, "encrypt", body)?;
    let answer: EncryptAnswer = serde_json::from_slice(&raw).map_err(|_| KeyError::Invalid)?;
    let version = version_of(service, &answer.name)?;
    let bytes = STANDARD
        .decode(answer.ciphertext)
        .map_err(|_| KeyError::Invalid)?;
    let intact = answer.verified_plaintext_crc32c
        && answer.verified_additional_authenticated_data_crc32c
        && answer
            .ciphertext_crc32c
            .is_some_and(|crc| crc.is(crc32c(&bytes)));
    if !intact {
        return Err(KeyError::Unavailable);
    }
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
    let ciphertext = STANDARD.encode(&wrapped.bytes);
    let aad_text = STANDARD.encode(aad);
    let body = || {
        let request = DecryptRequest {
            ciphertext: &ciphertext,
            additional_authenticated_data: &aad_text,
            ciphertext_crc32c: crc32c(&wrapped.bytes).to_string(),
            additional_authenticated_data_crc32c: crc32c(aad).to_string(),
        };
        json(&request, ciphertext.len() + aad_text.len() + 192)
    };
    let raw = call(service, "decrypt", body)?;
    let answer: DecryptAnswer = serde_json::from_slice(&raw).map_err(|_| KeyError::Invalid)?;
    let plaintext = STANDARD
        .decode(answer.plaintext.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| KeyError::Invalid)?;
    if !answer
        .plaintext_crc32c
        .is_some_and(|crc| crc.is(crc32c(&plaintext)))
    {
        return Err(KeyError::Unavailable);
    }
    Ok(plaintext)
}

/// The primary version, from the encrypt of a fixed probe.
pub(super) fn current(service: &GcpKeyService) -> Result<RootVersion, KeyError> {
    encrypt(service, PROBE, PROBE).map(|wrapped| wrapped.root_version)
}
