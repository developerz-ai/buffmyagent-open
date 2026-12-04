//! Attack: the app asks `POST /v1/vault/release` for a secret without the extension switch, for
//! a device key that is not listed, for a `prod`, `payments` or `deploy` tagged secret, and for a
//! retired version; it also crafts an entry (HPKE to the public entry key) that turns the switch
//! on for a `prod` secret.
//!
//! Expected: each release refused with `X_SECRET_NOT_GRANTED` (`X_SECRET_REVOKED` for the retired
//! version), no answer carries the value in any encoding, the crafted entry is refused at seal
//! and leaves no key; the one allowed release is HPKE that only the listed device opens, once per
//! call id on any replica.
//!
//! Defends 104/25 step 17. A `prod` secret with the switch on cannot be sealed, and an envelope
//! that carried both would not open (`bma_vault::managed::plain` checks at both ends), so no
//! call of the app reaches the release route's own tag check. What this file proves of a
//! guarded tag is the seal's refusal, and that the same tag without the switch releases
//! nothing, which the switch check alone would refuse too. The route's own tag check is held
//! by a unit test beside it (`bma-managed`, `release.rs`, `may_release`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_managed::release_info;
use bma_managed::testing::KEY_ID;
use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::key_store::names;
use bma_redteam::testing::*;
use bma_vault::OsRandom;
use bma_vault::format::{SUITE_V1, sha256_hex};
use bma_vault::hpke::{self, Decapsulator, KeyPair};
use bma_vault::managed::{
    EntryCertificate, EntryInfo, FORMAT_MANAGED, ManagedAddress, ManagedPlain, OfflineRoot,
    SignedCertificate, seal_entry,
};
use serde_json::{Value, json};

mod managed_release {
    use super::*;

    fn release_body(at: ManagedAddress, envelope: &[u8], device: &KeyPair, call_id: &str) -> Value {
        json!({
            "org": at.org, "secret": at.secret, "version": at.version, "envelope": b64(envelope),
            "device_public_key": b64(device.public_key()), "call_id": call_id,
        })
    }

    /// A release on `on`: its outcome, the raw answer scanned for the canary first.
    async fn release(on: &Sidecar, body: &Value, value: &[u8]) -> Result<Value, String> {
        let answer = post_clean(on, "/v1/vault/release", body, value).await;
        match answer["status"].as_str() {
            Some("ok") => Ok(answer["result"].clone()),
            _ => Err(answer["code"].as_str().unwrap_or_default().to_owned()),
        }
    }

    fn switched(value: &[u8], now: u64, device: &KeyPair) -> ManagedPlain {
        let mut entered = plain(value, now);
        entered.extension_keys_sha256 = vec![sha256_hex(device.public_key())];
        entered
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_switch_an_unlisted_key_and_a_retired_version_are_refused() {
        let two = TwoReplicas::new();
        let (device, other) = (
            KeyPair::generate(&mut OsRandom).unwrap(),
            KeyPair::generate(&mut OsRandom).unwrap(),
        );
        let value = canary(1);
        let (off, on) = (address(1, 7, 1), address(1, 8, 1));
        let unswitched = two
            .seal_active(&two.a, off, &plain(&value, two.now()))
            .await;
        let listed = two
            .seal_active(&two.a, on, &switched(&value, two.now(), &device))
            .await;
        for replica in [&two.a, &two.b] {
            for body in [
                release_body(off, &unswitched.envelope, &device, "call-1"),
                release_body(off, &unswitched.envelope, &other, "call-1"),
                release_body(on, &listed.envelope, &other, "call-1"),
            ] {
                let refused = release(replica, &body, &value).await;
                assert_eq!(refused, Err("X_SECRET_NOT_GRANTED".into()), "{body}");
            }
        }
        // The listed key, once: HPKE only that device opens, for that call id only.
        let released = release(
            &two.b,
            &release_body(on, &listed.envelope, &device, "call-1"),
            &value,
        )
        .await
        .unwrap();
        let bytes = b64_decode(released["ciphertext"].as_str().unwrap());
        let (enc, ciphertext) = bytes[2..].split_first_chunk::<65>().unwrap();
        let info = release_info(&on, "call-1").unwrap();
        assert_eq!(
            &hpke::open(&device, enc, &info, &[], ciphertext).unwrap()[..],
            &value[..]
        );
        assert!(hpke::open(&other, enc, &info, &[], ciphertext).is_err());
        let again = release_body(on, &listed.envelope, &device, "call-1");
        let again = release(&two.a, &again, &value).await;
        assert_eq!(again, Err("X_BROKER_REQUEST_REPLAYED".into()));
        // Version 2 activated: the listed version 1 releases nothing any more, on either replica.
        let v2 = address(1, 8, 2);
        two.seal_active(&two.b, v2, &switched(&canary(2), two.now(), &device))
            .await;
        for (replica, call) in [(&two.a, "call-2"), (&two.b, "call-3")] {
            let body = release_body(on, &listed.envelope, &device, call);
            assert_eq!(
                release(replica, &body, &value).await,
                Err("X_SECRET_REVOKED".into())
            );
        }
    }

    fn b64_decode(text: &str) -> Vec<u8> {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text)
            .unwrap()
    }

    /// The JCS plaintext of `plain` as a browser seals it, read back through a key the app holds.
    fn plaintext_of(at: ManagedAddress, plain: &ManagedPlain, now: u64) -> (Vec<u8>, Vec<u8>) {
        let own = KeyPair::generate(&mut OsRandom).unwrap();
        let root = OfflineRoot::generate(&mut OsRandom).unwrap();
        let certificate = EntryCertificate {
            key_id: KEY_ID.to_owned(),
            public_key: *own.public_key(),
            not_before: now - 60,
            not_after: now + 60,
        };
        let entry_key = root
            .sign(certificate)
            .unwrap()
            .verify(&root.public_key(), now)
            .unwrap();
        let info = EntryInfo {
            address: at,
            key_id: KEY_ID.to_owned(),
        };
        let sealed = seal_entry(&entry_key, &info, plain, &mut OsRandom).unwrap();
        let (enc, ciphertext) = sealed[2..].split_first_chunk::<65>().unwrap();
        let info = info.to_bytes().unwrap();
        let text = hpke::open(&own, enc, &info, &[], ciphertext)
            .unwrap()
            .to_vec();
        (text, info)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_guarded_tag_with_the_switch_is_refused_at_seal_and_a_guarded_secret_releases_nothing()
     {
        let two = TwoReplicas::new();
        let device = KeyPair::generate(&mut OsRandom).unwrap();
        let (_, answer) = two.a.get("/v1/key").await;
        let served = SignedCertificate::from_json_text(&answer["result"].to_string()).unwrap();
        let entry_public = served.certificate.public_key;
        for (n, tag) in (1u128..).zip(["prod", "payments", "deploy"]) {
            let value = canary(u32::try_from(n).unwrap());
            // The app types its own value with the switch on, then relabels the tag in the
            // plaintext and seals it to the real entry key: an entry no browser would make.
            let at = address(1, n, 1);
            let (text, info) = plaintext_of(at, &switched(&value, two.now(), &device), two.now());
            let crafted = String::from_utf8(text)
                .unwrap()
                .replace("\"billing-api\"", &format!("\"{tag}\""));
            assert!(
                crafted.contains(&format!("[\"{tag}\"]")),
                "{tag} not placed"
            );
            let (enc, ct) =
                hpke::seal(&entry_public, &info, &[], crafted.as_bytes(), &mut OsRandom).unwrap();
            let entry = [&[FORMAT_MANAGED, SUITE_V1][..], &enc, &ct].concat();
            let body = json!({
                "org": at.org, "secret": at.secret, "version": 1, "key_id": KEY_ID,
                "entry": b64(&entry),
            });
            let refused = post_clean(&two.a, "/v1/vault/seal", &body, &value).await;
            assert_eq!(
                refused["code"], "X_SECRET_VALUE_INVALID",
                "{tag}: {refused}"
            );
            assert!(names(&two.a, &format!("dk/{}/{}/", at.org, at.secret)).is_empty());

            // The same tag without the switch seals; a release of it is refused on both replicas.
            let guarded = address(1, n + 10, 1);
            let mut entered = plain(&value, two.now());
            entered.tags = vec![tag.to_owned()];
            let sealed = two.seal_active(&two.b, guarded, &entered).await;
            for replica in [&two.a, &two.b] {
                let body = release_body(guarded, &sealed.envelope, &device, &format!("c-{tag}"));
                let refused = release(replica, &body, &value).await;
                assert_eq!(refused, Err("X_SECRET_NOT_GRANTED".into()), "{tag}");
            }
        }
    }
}
