//! Attack: between the person's browser and the sidecar, the app alters an entry: the org or
//! secret id it forwards beside it, or the hosts sealed inside it (a flipped byte anywhere in the
//! HPKE encapsulation or ciphertext, the entry cut short or extended).
//!
//! Expected: the entry fails to open (`X_SECRET_DECRYPT_FAILED`, `X_SECRET_FORMAT_UNSUPPORTED`
//! for the format bytes), no key object is written, the entry nonce is not spent, and the
//! genuine entry still seals afterwards (104/25 "Formats": HPKE `info` binds org, secret, version
//! and key id; the hosts ride in the sealed plaintext). The app can seal an entry of its own to
//! the public entry key with hosts it picks, but only around a value it already knows: not this
//! row's attack.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::key_store::names;
use bma_redteam::testing::*;
use serde_json::{Value, json};

mod managed_entry_tamper {
    use super::*;

    async fn code(on: &Sidecar, body: &Value) -> String {
        let answer = post_clean(on, "/v1/vault/seal", body, &canary(1)).await;
        assert_ne!(answer["status"], "ok", "a tampered entry sealed: {answer}");
        answer["code"].as_str().unwrap_or_default().to_owned()
    }

    /// Nothing written, nothing spent, and the genuine entry still seals.
    async fn untouched(two: &TwoReplicas, entry: &Value) {
        assert!(
            names(&two.a, "dk/").is_empty(),
            "a tampered entry wrote a key"
        );
        assert!(
            names(&two.a, "consumed/").is_empty(),
            "a tampered entry spent the nonce"
        );
        let sealed = two.b.outcome("/v1/vault/seal", entry).await;
        assert!(sealed.is_ok(), "{sealed:?}");
    }

    fn entry_bytes(body: &Value) -> Vec<u8> {
        URL_SAFE_NO_PAD
            .decode(body["entry"].as_str().unwrap())
            .unwrap()
    }

    fn with_entry(body: &Value, bytes: &[u8]) -> Value {
        let mut body = body.clone();
        body["entry"] = json!(b64(bytes));
        body
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_forwarded_org_or_secret_changed() {
        let two = TwoReplicas::new();
        let entry = two.seal_body(address(1, 7, 1), &plain(&canary(1), two.now()));
        for (field, value) in [
            ("org", json!(address(2, 7, 1).org)),
            ("secret", json!(address(1, 8, 1).secret)),
        ] {
            let mut changed = entry.clone();
            changed[field] = value;
            for replica in [&two.a, &two.b] {
                assert_eq!(
                    code(replica, &changed).await,
                    "X_SECRET_DECRYPT_FAILED",
                    "{field}"
                );
            }
        }
        untouched(&two, &entry).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_flipped_byte_anywhere_in_the_entry() {
        let two = TwoReplicas::new();
        let mut entered = plain(&canary(1), two.now());
        entered.binding.hosts = vec!["api.example.com".into(), "files.example.com".into()];
        let entry = two.seal_body(address(1, 7, 1), &entered);
        let bytes = entry_bytes(&entry);
        for at in 0..bytes.len() {
            let mut flipped = bytes.clone();
            flipped[at] ^= 0x01;
            let replica = if at % 2 == 0 { &two.a } else { &two.b };
            let refused = code(replica, &with_entry(&entry, &flipped)).await;
            let expected = if at < 2 {
                "X_SECRET_FORMAT_UNSUPPORTED"
            } else {
                "X_SECRET_DECRYPT_FAILED"
            };
            assert_eq!(refused, expected, "byte {at}");
        }
        untouched(&two, &entry).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_entry_cut_short_or_extended() {
        let two = TwoReplicas::new();
        let entry = two.seal_body(address(1, 7, 1), &plain(&canary(1), two.now()));
        let bytes = entry_bytes(&entry);
        let mut longer = bytes.clone();
        longer.extend_from_slice(b"hosts:sink.example.com");
        for altered in [
            bytes[..bytes.len() - 1].to_vec(),
            bytes[..bytes.len() / 2].to_vec(),
            bytes[..2].to_vec(),
            Vec::new(),
            longer,
        ] {
            for replica in [&two.a, &two.b] {
                let refused = code(replica, &with_entry(&entry, &altered)).await;
                assert_eq!(
                    refused,
                    "X_SECRET_DECRYPT_FAILED",
                    "{} bytes",
                    altered.len()
                );
            }
        }
        untouched(&two, &entry).await;
    }
}
