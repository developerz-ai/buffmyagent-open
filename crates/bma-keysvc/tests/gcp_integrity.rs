//! Cloud KMS integrity fields: every request carries the CRC32C of what it sends, every answer's
//! is checked, and the key version is read from an answer that spells the project another way.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_keysvc::gcp::crc32c;
use bma_keysvc::{KeyError, KeyService};
use serde_json::json;
use support::{KEY, Local, service};

/// An encrypt answer for `ciphertext` naming `name`, with the integrity fields set as given.
fn encrypted(name: &str, ciphertext: &[u8], crc: u32, verified: bool) -> String {
    json!({
        "name": name,
        "ciphertext": STANDARD.encode(ciphertext),
        "ciphertextCrc32c": crc.to_string(),
        "verifiedPlaintextCrc32c": verified,
        "verifiedAdditionalAuthenticatedDataCrc32c": verified,
    })
    .to_string()
}

#[test]
fn requests_carry_the_checksums_of_what_they_send() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    let wrapped = keys.wrap(b"org-key", b"aad").unwrap();
    let encrypt = local.google.seen().pop().unwrap().json();
    assert_eq!(encrypt["plaintextCrc32c"], crc32c(b"org-key").to_string());
    assert_eq!(
        encrypt["additionalAuthenticatedDataCrc32c"],
        crc32c(b"aad").to_string()
    );
    keys.unwrap(&wrapped, b"aad").unwrap();
    let decrypt = local.google.seen().pop().unwrap().json();
    assert_eq!(
        decrypt["ciphertextCrc32c"],
        crc32c(&wrapped.bytes).to_string()
    );
    assert_eq!(
        decrypt["additionalAuthenticatedDataCrc32c"],
        crc32c(b"aad").to_string()
    );
}

#[test]
fn an_answer_whose_checksum_does_not_hold_is_not_used() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    keys.ready().unwrap();
    let name = format!("{KEY}/cryptoKeyVersions/3");
    let bytes = b"ciphertext";
    for (crc, verified) in [(crc32c(bytes) ^ 1, true), (crc32c(bytes), false)] {
        local.script(
            "cloudkms.googleapis.com",
            200,
            &encrypted(&name, bytes, crc, verified),
        );
        assert_eq!(keys.wrap(b"k", b"a").map(drop), Err(KeyError::Unavailable));
    }
    local.script(
        "cloudkms.googleapis.com",
        200,
        "{\"name\":\"x\",\"ciphertext\":\"AAAA\"}",
    );
    assert_eq!(keys.wrap(b"k", b"a").map(drop), Err(KeyError::Invalid));

    let wrapped = keys.wrap(b"org-key", b"a").unwrap();
    let plaintext = STANDARD.encode(b"org-key");
    for crc in [Some(crc32c(b"org-key") ^ 1), None] {
        let mut answer = json!({ "plaintext": plaintext });
        if let Some(crc) = crc {
            answer["plaintextCrc32c"] = json!(crc.to_string());
        }
        local.script("cloudkms.googleapis.com", 200, &answer.to_string());
        assert_eq!(
            keys.unwrap(&wrapped, b"a").map(|_| ()),
            Err(KeyError::Unavailable)
        );
    }
    // The checksum as a JSON number is read too.
    let answer = json!({ "plaintext": plaintext, "plaintextCrc32c": crc32c(b"org-key") });
    local.script("cloudkms.googleapis.com", 200, &answer.to_string());
    assert_eq!(&keys.unwrap(&wrapped, b"a").unwrap()[..], b"org-key");
}

#[test]
fn the_version_is_read_whatever_the_project_segment_says() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    keys.ready().unwrap();
    let bytes = b"ciphertext";
    let numbered = "projects/123456/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/7";
    local.script(
        "cloudkms.googleapis.com",
        200,
        &encrypted(numbered, bytes, crc32c(bytes), true),
    );
    assert_eq!(keys.wrap(b"k", b"a").unwrap().root_version.0, 7);
    for name in [
        "projects/123456/locations/l/keyRings/r2/cryptoKeys/k/cryptoKeyVersions/7",
        "projects/123456/locations/l/keyRings/r/cryptoKeys/kk/cryptoKeyVersions/7",
        "keyRings/r/cryptoKeys/k/cryptoKeyVersions/7",
        "projects/1/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/+7",
        "projects/1/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/",
    ] {
        local.script(
            "cloudkms.googleapis.com",
            200,
            &encrypted(name, bytes, crc32c(bytes), true),
        );
        assert_eq!(
            keys.wrap(b"k", b"a").map(drop),
            Err(KeyError::Invalid),
            "{name}"
        );
    }
}
