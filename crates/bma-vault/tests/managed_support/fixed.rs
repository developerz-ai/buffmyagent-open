//! Builds `vectors/managed-vault-v1.json` from fixed inputs. `tests/managed_vectors.rs` checks the
//! committed file against this, and replays each output against the AAD, `info` and statement
//! written out as text, so a change on either side is caught.

use bma_vault::format::hex;
use bma_vault::hpke::Decapsulator;
use bma_vault::managed::entry::seal_entry_with_ephemeral;
use bma_vault::managed::envelope::seal_envelope_with_nonce;
use bma_vault::managed::hierarchy::wrap_data_key_with_nonce;
use bma_vault::managed::{EntryCertificate, GateChange, Pointer, PointerState, peek_envelope};
use serde_json::{Value, json};

use super::*;

const ENVELOPE_NONCE: [u8; 12] = [0x38; 12];
const WRAP_NONCE: [u8; 12] = [0x39; 12];
const RELEASED_NONCE: [u8; 12] = [0x3a; 12];

pub fn info_text(org: &str, secret: &str, version: u64, key_id: &str) -> String {
    format!(
        r#"{{"ctx":"bma-managed/v1/entry","key_id":"{key_id}","org":"{org}","secret":"{secret}","version":{version}}}"#
    )
}

pub fn envelope() -> Vec<u8> {
    seal_envelope_with_nonce(
        &plain(VALUE),
        &here(),
        &data_key(),
        ROOT_VERSION,
        &dk_id(),
        &ENVELOPE_NONCE,
    )
    .unwrap()
}

/// The envelope of a secret with the extension switch on (no gates, no guarded tag).
pub fn released_envelope() -> Vec<u8> {
    seal_envelope_with_nonce(
        &released(VALUE),
        &here(),
        &data_key(),
        ROOT_VERSION,
        &dk_id(),
        &RELEASED_NONCE,
    )
    .unwrap()
}

pub fn entry() -> Vec<u8> {
    seal_entry_with_ephemeral(
        &entry_public(),
        &info(here(), KEY_ID),
        &plain(VALUE),
        &ephemeral(),
    )
    .unwrap()
}

fn reject_envelope(name: &str, bytes: &[u8], org: &str, secret: &str, version: u64) -> Value {
    json!({ "name": name, "kind": "envelope", "envelope": hex(bytes), "org": org,
            "secret": secret, "version": version, "code": "X_SECRET_DECRYPT_FAILED" })
}

fn reject_entry(name: &str, bytes: &[u8], info: (&str, &str, u64, &str), code: &str) -> Value {
    json!({ "name": name, "kind": "entry", "entry": hex(bytes), "org": info.0,
            "secret": info.1, "version": info.2, "key_id": info.3, "code": code })
}

fn reject_certificate(name: &str, wire: &str, root: [u8; 32], now: u64) -> Value {
    json!({ "name": name, "kind": "certificate", "certificate": wire,
            "root_public": hex(&root), "now": now, "code": "X_SECRET_ENTRY_KEY_STALE" })
}

/// The envelope with hosts edited in its clear header.
pub fn tampered_hosts() -> Vec<u8> {
    let envelope = envelope();
    let (_, header, _, _) = split(&envelope);
    let edited = String::from_utf8(header.to_vec())
        .unwrap()
        .replace("api.example.com", "api.example.net");
    with_header(&envelope, edited.as_bytes())
}

/// An envelope whose AAD names other hosts than the plaintext, sealed consistently under the
/// data key: only the inside/outside comparison refuses it.
pub fn mismatched() -> Vec<u8> {
    let envelope = envelope();
    let text = envelope_text(&envelope);
    let (_, header, nonce, _) = split(&envelope);
    let header = String::from_utf8(header.to_vec())
        .unwrap()
        .replace("api.example.com", "api.example.net");
    let sealed = gcm(&[0x32; 32], nonce, header.as_bytes(), text.as_bytes(), true);
    let rebuilt = with_header(&envelope, header.as_bytes());
    [&rebuilt[..26 + header.len() + 12], &sealed].concat()
}

fn rejects(entry_plain: &str) -> Value {
    let (envelope, entry) = (envelope(), entry());
    let good = info(here(), KEY_ID);
    let short = entry_plain.replace(
        &format!(r#""value":"{}""#, base64url(VALUE)),
        r#""value":"YWJj""#,
    );
    // The extension switch on a secret it can never be on for: one tagged `prod` (no gates),
    // and one under signed gates (no guarded tag).
    let switch_on = format!(r#""extension_keys_sha256":["{}"]"#, extension_key());
    let tagged = r#""tags":["billing-api","payments"]"#;
    let gated_on = entry_plain
        .replace(r#""extension_keys_sha256":[]"#, &switch_on)
        .replace(tagged, r#""tags":["billing-api"]"#);
    let at = gated_on.find(r#""signed_gates":{"#).unwrap();
    let end = at + gated_on[at..].find("},").unwrap() + 1;
    let prod = format!(
        r#"{}"signed_gates":null{}"#,
        &gated_on[..at],
        &gated_on[end..]
    )
    .replace(r#""tags":["billing-api"]"#, r#""tags":["prod"]"#);
    assert!(gated_on.contains(&switch_on) && prod.contains(r#""tags":["prod"]"#));
    let wire = |root: &OfflineRoot, cert: EntryCertificate| {
        root.sign(cert).unwrap().to_json_text().unwrap()
    };
    json!([
        reject_envelope("envelope-other-org", &envelope, OTHER_ORG, ITEM, 3),
        reject_envelope("envelope-other-secret", &envelope, ORG, OTHER_ITEM, 3),
        reject_envelope("envelope-relabelled-version", &envelope, ORG, ITEM, 4),
        reject_envelope("envelope-tampered-hosts", &tampered_hosts(), ORG, ITEM, 3),
        reject_envelope("envelope-inner-outer-mismatch", &mismatched(), ORG, ITEM, 3),
        reject_entry(
            "entry-other-org",
            &entry,
            (OTHER_ORG, ITEM, 3, KEY_ID),
            "X_SECRET_DECRYPT_FAILED"
        ),
        reject_entry(
            "entry-other-secret",
            &entry,
            (ORG, OTHER_ITEM, 3, KEY_ID),
            "X_SECRET_DECRYPT_FAILED"
        ),
        reject_entry(
            "entry-other-version",
            &entry,
            (ORG, ITEM, 4, KEY_ID),
            "X_SECRET_DECRYPT_FAILED"
        ),
        reject_entry(
            "entry-wrong-key-id",
            &entry,
            (ORG, ITEM, 3, "entry-2025-01"),
            "X_SECRET_DECRYPT_FAILED"
        ),
        reject_entry(
            "entry-short-value",
            &raw_entry(&good, short.as_bytes()),
            (ORG, ITEM, 3, KEY_ID),
            "X_SECRET_VALUE_INVALID"
        ),
        reject_entry(
            "entry-extension-switch-on-prod",
            &raw_entry(&good, prod.as_bytes()),
            (ORG, ITEM, 3, KEY_ID),
            "X_SECRET_VALUE_INVALID"
        ),
        reject_entry(
            "entry-extension-switch-with-signed-gates",
            &raw_entry(&good, gated_on.as_bytes()),
            (ORG, ITEM, 3, KEY_ID),
            "X_SECRET_VALUE_INVALID"
        ),
        reject_certificate(
            "certificate-expired",
            &wire(&root(), certificate()),
            root().public_key(),
            NOT_AFTER + 1
        ),
        reject_certificate(
            "certificate-not-yet-valid",
            &wire(&root(), certificate()),
            root().public_key(),
            NOT_BEFORE - 1
        ),
        reject_certificate(
            "certificate-other-root",
            &wire(&other_root(), certificate()),
            root().public_key(),
            NOW
        ),
    ])
}

/// RFC 4648 section 5 without padding, written out for the test.
pub fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for index in 0..=chunk.len() {
            out.push(char::from(
                ALPHABET[((n >> (18 - 6 * index)) & 63) as usize],
            ));
        }
    }
    out
}

/// The whole file.
pub fn vectors() -> Value {
    let (envelope, entry) = (envelope(), entry());
    let header = peek_envelope(&envelope).unwrap();
    let (_, aad, _, _) = split(&envelope);
    let wrapped = wrap_data_key_with_nonce(&org_key(), &here(), &data_key(), &WRAP_NONCE).unwrap();
    let pointer = Pointer {
        version: 3,
        dk_id: dk_id(),
        aad_sha256: header.aad_sha256,
        state: PointerState::Active,
    };
    let change = GateChange {
        address: here(),
        signed_gates: Some(gates()),
        nonce: "gate-change-0001".into(),
        exp: 1_900_000_600,
    };
    let signed = root().sign(certificate()).unwrap();
    let entry_plain = envelope_text(&envelope);
    let released = released_envelope();
    let released_header = peek_envelope(&released).unwrap();
    let (_, released_aad, _, _) = split(&released);
    json!({
        "schema": 1,
        "format": 2,
        "suite": "HPKE DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM; base mode",
        "note": "Every value here is made up. Keys are fixed bytes, not secrets.",
        "inputs": {
            "org": ORG, "secret": ITEM, "version": 3, "key_id": KEY_ID,
            "dk_id": dk_id().to_hex(), "root_version": ROOT_VERSION,
            "org_key": hex(&[0x31; 32]), "data_key": hex(&[0x32; 32]),
            "entry_ikm": hex(&[0x34; 32]), "entry_public": hex(entry_key().public_key()),
            "ephemeral_ikm": hex(&[0x37; 32]), "root_seed": hex(&[0x35; 32]),
            "root_public": hex(&root().public_key()), "now": NOW, "value": hex(VALUE),
        },
        "org_key_aad": format!(r#"{{"org":"{ORG}"}}"#),
        "entry_key_aad": format!(r#"{{"ctx":"bma-managed/v1/entry-key","key_id":"{KEY_ID}"}}"#),
        "data_key_wrap": {
            "aad": format!(r#"{{"org":"{ORG}","secret":"{ITEM}","version":3}}"#),
            "nonce": hex(&WRAP_NONCE), "wrapped": hex(&wrapped),
        },
        "certificate": {
            "signed_bytes": String::from_utf8(certificate().to_bytes().unwrap()).unwrap(),
            "wire": signed.to_json_text().unwrap(),
        },
        "entry": {
            "info": info_text(ORG, ITEM, 3, KEY_ID), "plain": entry_plain.clone(),
            "sealed": hex(&entry),
        },
        "envelope": {
            "aad": String::from_utf8(aad.to_vec()).unwrap(),
            "aad_sha256": hex(&header.aad_sha256), "nonce": hex(&ENVELOPE_NONCE),
            "plain": entry_plain.clone(), "bytes": hex(&envelope),
        },
        "envelope_extension": {
            "aad": String::from_utf8(released_aad.to_vec()).unwrap(),
            "aad_sha256": hex(&released_header.aad_sha256), "nonce": hex(&RELEASED_NONCE),
            "plain": envelope_text(&released), "bytes": hex(&released),
        },
        "pointer": String::from_utf8(pointer.to_bytes().unwrap()).unwrap(),
        "gate_change": String::from_utf8(change.to_bytes().unwrap()).unwrap(),
        "rejects": rejects(&entry_plain),
        "form": super::forms::vectors(),
    })
}
