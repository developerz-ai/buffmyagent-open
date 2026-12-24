//! Every reject fixture of `vectors/credential-forms/inject/rejects.json` (slice 104/27) is
//! refused at seal, where the file says.
#![cfg(test)]

use bma_managed::testing::{KEY_ID, World, address};
use bma_managed::{SealRequest, UNUSABLE_RULES};
use bma_types::Code;

fn world() -> (tempfile::TempDir, World) {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    (dir, world)
}

/// `vectors/credential-forms/inject/rejects.json`: each case sealed as a page that skips the
/// vault's own checks would seal it, and refused where the file says.
#[test]
fn every_reject_fixture_is_refused_by_the_check_it_names() {
    use base64::Engine as _;
    use serde_json::{Value, json};
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/credential-forms/inject/rejects.json");
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for case in cases {
        let (_dir, world) = world();
        let at = address(1, 7, 1);
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let kind_of = |name: &str| {
            let listed = case["form"].as_array().unwrap();
            let field = listed.iter().find(|field| field["name"] == name).unwrap();
            field["type"].as_str().unwrap().to_owned()
        };
        // A base32 seed where a rule may read one, plain words otherwise.
        let value = |name: &str| match kind_of(name).as_str() {
            "totp_seed" => b64(b"MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U"),
            // Plain words: no literal here reads as a credential.
            _ => b64(b"made-up-words-for-a-test"),
        };
        let sealed: serde_json::Map<String, Value> = case["sealed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| {
                (
                    name.as_str().unwrap().to_owned(),
                    json!(value(name.as_str().unwrap())),
                )
            })
            .collect();
        let plaintext = json!({
            "binding": { "allow_private": false, "hosts": ["api.example.com"], "ports": [443] },
            "entered_at": world.clock.now(),
            "entered_by": bma_managed::testing::USER,
            "entry_nonce": b64(&[7u8; 16]),
            "extension_keys_sha256": [],
            "fields": sealed,
            "form": case["form"],
            "inject": case["inject"],
            "request": null,
            "signed_gates": null,
            "tags": [],
        });
        let entry = world.raw_entry(at, plaintext.to_string().as_bytes());
        let request = SealRequest {
            address: at,
            key_id: KEY_ID,
            entry: &entry,
        };
        let refused = world.a.vault.seal(&request).unwrap_err();
        let name = case["name"].as_str().unwrap();
        let expected = match case["where"].as_str().unwrap() {
            "shape" => (Code::SecretFormatUnsupported, None),
            "forced" | "label" => (Code::SecretValueInvalid, None),
            "reference" => (Code::SecretValueInvalid, Some(UNUSABLE_RULES)),
            other => panic!("{name}: unknown check {other}"),
        };
        assert_eq!((refused.code, refused.cause), expected, "{name}");
    }
}
