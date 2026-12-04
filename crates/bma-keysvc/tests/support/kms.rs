//! The fake Cloud KMS: encrypt and decrypt with additional data and the CRC32C integrity
//! fields, as Google documents them. Not encryption: a record the decrypt can check.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_keysvc::gcp::crc32c;
use serde_json::{Value, json};

use super::google::{KEY, Seen, State};

/// Whether the request's `field` is the CRC32C (as the JSON API's int64 text) of base64 `of`.
fn crc_matches(body: &Value, field: &str, of: &str) -> bool {
    let bytes = STANDARD.decode(of).unwrap_or_default();
    body[field].as_str() == Some(crc32c(&bytes).to_string().as_str())
}

pub fn kms(state: &State, path: &str, seen: &Seen) -> (u16, Value) {
    let body = seen.json();
    let aad = body["additionalAuthenticatedData"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let aad_ok = crc_matches(&body, "additionalAuthenticatedDataCrc32c", &aad);
    if path == format!("/v1/{KEY}:encrypt") {
        let plain = STANDARD
            .decode(body["plaintext"].as_str().unwrap())
            .unwrap();
        // Not encryption: a record the decrypt can check. The plaintext is reversed so a test
        // that looks for it in a ciphertext does not find it by accident.
        let sealed = json!({ "v": state.primary, "aad": aad, "p": STANDARD.encode(plain.iter().rev().copied().collect::<Vec<_>>()) });
        let name = format!("{KEY}/cryptoKeyVersions/{}", state.primary);
        let ciphertext = sealed.to_string();
        let plain_ok = crc_matches(
            &body,
            "plaintextCrc32c",
            body["plaintext"].as_str().unwrap(),
        );
        return (
            200,
            json!({
                "name": name,
                "ciphertext": STANDARD.encode(&ciphertext),
                "ciphertextCrc32c": crc32c(ciphertext.as_bytes()).to_string(),
                "verifiedPlaintextCrc32c": plain_ok,
                "verifiedAdditionalAuthenticatedDataCrc32c": aad_ok,
                "protectionLevel": "HSM",
            }),
        );
    }
    if path == format!("/v1/{KEY}:decrypt") {
        // A checksum that does not match what arrived is refused, as KMS documents.
        let cipher_ok = crc_matches(
            &body,
            "ciphertextCrc32c",
            body["ciphertext"].as_str().unwrap_or(""),
        );
        if !cipher_ok || !aad_ok {
            return (400, json!({ "error": "checksum mismatch" }));
        }
        let raw = STANDARD
            .decode(body["ciphertext"].as_str().unwrap_or(""))
            .unwrap_or_default();
        let Ok(sealed) = serde_json::from_slice::<Value>(&raw) else {
            return (400, json!({ "error": "Decryption failed" }));
        };
        if sealed["aad"] != aad.as_str() {
            return (400, json!({ "error": "Decryption failed" }));
        }
        let plain: Vec<u8> = STANDARD
            .decode(sealed["p"].as_str().unwrap())
            .unwrap()
            .into_iter()
            .rev()
            .collect();
        return (
            200,
            json!({
                "plaintext": STANDARD.encode(&plain),
                "plaintextCrc32c": crc32c(&plain).to_string(),
                "usedPrimary": true,
            }),
        );
    }
    (404, Value::Null)
}
