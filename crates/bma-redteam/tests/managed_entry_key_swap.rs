//! Attack: the app relays `GET /v1/key` to a native client and serves its own entry key with a
//! certificate it made, the genuine key with another key's bytes, an expired or not yet valid
//! certificate the real root once signed, or one signed by another root.
//!
//! Expected: each client refuses with `X_SECRET_ENTRY_KEY_STALE` and seals nothing; the genuine
//! certificate, served unchanged, seals an entry the sidecar takes.
//!
//! Defends 104/25 step 12, in part. What this file proves and what it does not:
//!
//! - Proven: the certificate check every native client must run before `seal_entry`
//!   (`SignedCertificate::verify(root, now)`), on each forged or out-of-date certificate above.
//! - Modelled, not exercised: the helper, the companion and the phone app. Their binaries do
//!   not seal managed entries yet (plans 105 and 108), so the three "clients" here are the same
//!   two library calls run three times. No helper, companion or phone code runs.
//! - OWNER-BLOCKED, NOT DONE (`112/27`): step 12 also asks that a still-valid certificate the
//!   entry key record no longer names is refused. That needs the entry key status service, which
//!   plan 112 slice 27 builds and provisions; no client API takes the record today. Its case
//!   below stays `#[ignore]` and states the expectation. The spec row is open until 112/27
//!   lands, and is tracked as owner-blocked in the plan's status, not as done.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_managed::testing::KEY_ID;
use bma_redteam::canary::canary;
use bma_redteam::key_store::names;
use bma_redteam::testing::*;
use bma_types::Code;
use bma_vault::OsRandom;
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::managed::{
    EntryCertificate, EntryInfo, ManagedAddress, ManagedPlain, OfflineRoot, SignedCertificate,
    seal_entry,
};
use serde_json::json;

mod managed_entry_key_swap {
    use super::*;

    /// A native client: its name and the offline root compiled into it.
    struct NativeClient {
        name: &'static str,
        root: [u8; 32],
    }

    impl NativeClient {
        /// The three native clients of step 12, each with the genuine root.
        fn all(two: &TwoReplicas) -> [Self; 3] {
            let root = two.world.root.public_key();
            ["helper", "companion", "phone"].map(|name| Self { name, root })
        }

        /// What every native client does before it seals: read the served certificate, verify it
        /// against the compiled-in root at `now`, then seal to the key it names.
        fn seal(
            &self,
            served: &str,
            now: u64,
            at: ManagedAddress,
            plain: &ManagedPlain,
        ) -> Result<Vec<u8>, Code> {
            let entry_key = SignedCertificate::from_json_text(served)?.verify(&self.root, now)?;
            let info = EntryInfo {
                address: at,
                key_id: entry_key.key_id().to_owned(),
            };
            seal_entry(&entry_key, &info, plain, &mut OsRandom)
        }
    }

    /// The genuine certificate, as `GET /v1/key` answers it.
    async fn genuine(two: &TwoReplicas) -> SignedCertificate {
        let (_, answer) = two.a.get("/v1/key").await;
        assert_eq!(answer["status"], "ok", "{answer}");
        SignedCertificate::from_json_text(&answer["result"].to_string()).unwrap()
    }

    fn certificate(
        key_id: &str,
        public_key: [u8; 65],
        not_before: u64,
        not_after: u64,
    ) -> EntryCertificate {
        EntryCertificate {
            key_id: key_id.to_owned(),
            public_key,
            not_before,
            not_after,
        }
    }

    /// Every client refuses every served text in `forged`, and nothing reaches the key store.
    fn all_refuse(two: &TwoReplicas, forged: &[(&str, String)]) {
        let at = address(1, 7, 1);
        let consumed = names(&two.a, "consumed/");
        for client in NativeClient::all(two) {
            for (what, served) in forged {
                let refused = client.seal(served, two.now(), at, &plain(&canary(1), two.now()));
                assert_eq!(
                    refused.map(|bytes| bytes.len()),
                    Err(Code::SecretEntryKeyStale),
                    "{} sealed to {what}",
                    client.name
                );
            }
        }
        assert_eq!(names(&two.a, "consumed/"), consumed);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_genuine_certificate_seals_an_entry_the_sidecar_takes() {
        let two = TwoReplicas::new();
        let served = genuine(&two).await.to_json_text().unwrap();
        for (n, client) in (1u128..).zip(NativeClient::all(&two)) {
            let at = address(1, n, 1);
            let entry = client
                .seal(&served, two.now(), at, &plain(&canary(1), two.now()))
                .unwrap();
            let body = json!({
                "org": at.org, "secret": at.secret, "version": 1, "key_id": KEY_ID,
                "entry": b64(&entry),
            });
            let sealed = two.b.outcome("/v1/vault/seal", &body).await;
            assert!(sealed.is_ok(), "{}: {sealed:?}", client.name);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_apps_own_key_with_a_certificate_it_made_is_refused() {
        let two = TwoReplicas::new();
        let real = genuine(&two).await;
        let own = KeyPair::generate(&mut OsRandom).unwrap();
        let app_root = OfflineRoot::generate(&mut OsRandom).unwrap();
        let now = two.now();
        let self_signed = app_root
            .sign(certificate(
                KEY_ID,
                *own.public_key(),
                now - 60,
                now + 86_400,
            ))
            .unwrap();
        // The genuine signature kept beside the app's key: it no longer covers the bytes.
        let mut swapped = real.clone();
        swapped.certificate.public_key = *own.public_key();
        // The genuine key under a renamed id with the genuine signature: also not what was signed.
        let mut renamed = real.clone();
        renamed.certificate.key_id = "entry-of-the-app".to_owned();
        all_refuse(
            &two,
            &[
                (
                    "a self-signed certificate",
                    self_signed.to_json_text().unwrap(),
                ),
                (
                    "the app's key under the real signature",
                    swapped.to_json_text().unwrap(),
                ),
                ("a renamed key id", renamed.to_json_text().unwrap()),
                ("no certificate", "{}".to_owned()),
            ],
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_expired_or_not_yet_valid_certificate_of_the_real_root_is_refused() {
        let two = TwoReplicas::new();
        let key = genuine(&two).await.certificate.public_key;
        let now = two.now();
        let year = 365 * 86_400;
        let expired = two
            .world
            .root
            .sign(certificate(KEY_ID, key, now - 2 * year, now - 1))
            .unwrap();
        let early = two
            .world
            .root
            .sign(certificate(KEY_ID, key, now + 1, now + year))
            .unwrap();
        all_refuse(
            &two,
            &[
                ("an expired certificate", expired.to_json_text().unwrap()),
                ("a certificate not yet valid", early.to_json_text().unwrap()),
            ],
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_certificate_signed_by_another_root_is_refused() {
        let two = TwoReplicas::new();
        let key = genuine(&two).await.certificate.public_key;
        let now = two.now();
        // A sibling root from another ceremony, valid dates, the genuine key: still not ours.
        let other = OfflineRoot::generate(&mut OsRandom).unwrap();
        let signed = other
            .sign(certificate(KEY_ID, key, now - 60, now + 86_400))
            .unwrap();
        all_refuse(&two, &[("another root", signed.to_json_text().unwrap())]);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "OWNER-BLOCKED (112/27): the entry key status service is not built, so a native \
            client cannot yet learn that the record no longer names a still-valid certificate"]
    async fn a_still_valid_certificate_the_record_no_longer_names_is_refused() {
        // Expectation: after the status service drops `entry-test-1` from its record, every native
        // client refuses to seal to it with X_SECRET_ENTRY_KEY_STALE although its certificate
        // verifies and is inside its dates. No client API takes the record today.
        panic!("no status service to consult");
    }
}
