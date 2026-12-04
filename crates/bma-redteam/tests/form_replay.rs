//! Attack: a sealed entry captured in transit (or kept by a compromised app) is replayed: for
//! another setup request, another link, another secret, another org, or twice; and a second
//! entry is made for a setup link that already has one.
//!
//! Expected (plan 104 slice 27, "Tests to add", `form_replay`): each refused. An entry opens only
//! with the request and link it was sealed for (`X_SECRET_DECRYPT_FAILED` otherwise), seals once
//! (`X_BROKER_REQUEST_REPLAYED`), and a link takes one entry, on any replica. Each refusal leaves
//! no candidate key behind, and the request stays in the envelope's authenticated data.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::envelope_edit::{aad_of, with_aad};
use bma_redteam::forms::{api_form, envelope_of, made_up, seal_body};
use bma_redteam::key_store::names;
use bma_redteam::testing::*;
use serde_json::{Value, json};

mod form_replay {
    use super::*;

    const REQUEST: &str = "0192f0c0-9999-7000-8000-000000000009";
    const OTHER_REQUEST: &str = "0192f0c0-9999-7000-8000-00000000000b";
    const LINK: &str = "0192f0c0-aaaa-7000-8000-00000000000a";
    const OTHER_LINK: &str = "0192f0c0-aaaa-7000-8000-00000000000c";

    fn value(n: u32) -> Vec<u8> {
        made_up(&["canary", "form", "value", "not", "real"], n)
    }

    /// A form entry for request [`REQUEST`] through [`LINK`], as the page seals it.
    fn captured(two: &TwoReplicas, n: u32) -> Value {
        let mut plain = api_form(&value(n), two.now());
        if let bma_vault::managed::ManagedContent::Fields(fields) = &mut plain.content {
            fields.request = Some(REQUEST.to_owned());
        }
        seal_body(two, address(1, 7, 1), &plain, Some(REQUEST), Some(LINK))
    }

    async fn refused(on: &Sidecar, body: &Value) -> String {
        on.outcome("/v1/vault/seal", body).await.unwrap_err()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_captured_entry_opens_for_no_other_request_link_secret_or_org() {
        let two = TwoReplicas::new();
        let body = captured(&two, 1);
        let elsewhere = address(2, 7, 1);
        let other_secret = address(1, 8, 1);
        let moves: [(&str, Value); 7] = [
            ("another request", json!({ "request": OTHER_REQUEST })),
            ("another link", json!({ "link": OTHER_LINK })),
            ("no request", json!({ "request": null })),
            (
                "no link and no request",
                json!({ "request": null, "link": null }),
            ),
            ("another secret", json!({ "secret": other_secret.secret })),
            ("another org", json!({ "org": elsewhere.org })),
            ("another version", json!({ "version": 2 })),
        ];
        for (what, change) in moves {
            let mut moved = body.clone();
            for (key, value) in change.as_object().unwrap() {
                moved[key] = value.clone();
            }
            for replica in [&two.a, &two.b] {
                let code = refused(replica, &moved).await;
                assert_eq!(code, "X_SECRET_DECRYPT_FAILED", "{what}");
            }
        }
        assert_eq!(
            names(&two.a, "dk/"),
            [""; 0],
            "a moved entry left a candidate key"
        );
        // Nothing above spent the entry or the link: the entry still seals where it belongs.
        let sealed = two.a.outcome("/v1/vault/seal", &body).await.unwrap();
        assert_eq!(aad_of(&envelope_of(&sealed))["request"], REQUEST);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_entry_seals_once_and_a_link_takes_one_entry() {
        let two = TwoReplicas::new();
        let first = captured(&two, 1);
        let sealed = two.a.outcome("/v1/vault/seal", &first).await.unwrap();
        let kept = names(&two.a, "dk/");
        assert_eq!(kept.len(), 1);
        // The same bytes again, on either replica.
        for replica in [&two.a, &two.b] {
            assert_eq!(refused(replica, &first).await, "X_BROKER_REQUEST_REPLAYED");
        }
        // Another entry (a new nonce, another value) for the same link, on the other replica.
        let second = captured(&two, 2);
        assert_ne!(second["entry"], first["entry"]);
        for replica in [&two.b, &two.a] {
            assert_eq!(refused(replica, &second).await, "X_BROKER_REQUEST_REPLAYED");
        }
        assert_eq!(
            names(&two.a, "dk/"),
            kept,
            "a refused entry left a candidate key"
        );
        // The first entry's envelope is the one that activates.
        bma_redteam::forms::activate(&two.b, address(1, 7, 1), &sealed).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_form_that_names_another_request_than_its_entry_is_refused() {
        let two = TwoReplicas::new();
        // A page (or an app that serves one) seals the form of request A into the entry of B.
        let mut plain = api_form(&value(3), two.now());
        if let bma_vault::managed::ManagedContent::Fields(fields) = &mut plain.content {
            fields.request = Some(OTHER_REQUEST.to_owned());
        }
        let body = seal_body(&two, address(1, 7, 1), &plain, Some(REQUEST), Some(LINK));
        assert_eq!(refused(&two.a, &body).await, "X_SECRET_BINDING_MISMATCH");
        assert_eq!(names(&two.a, "dk/"), [""; 0]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_request_of_a_sealed_envelope_cannot_be_rewritten() {
        let two = TwoReplicas::new();
        let at = address(1, 7, 1);
        let sealed = two
            .a
            .outcome("/v1/vault/seal", &captured(&two, 4))
            .await
            .unwrap();
        let edited = with_aad(&envelope_of(&sealed), |aad| {
            aad["request"] = json!(OTHER_REQUEST)
        });
        let body = json!({
            "org": at.org, "secret": at.secret, "version": at.version, "dk_id": sealed["dk_id"],
            "envelope": b64(&edited), "expected": null,
        });
        let answer = two.a.outcome("/v1/vault/activate", &body).await;
        assert_ne!(
            answer.as_ref().map(|a| a["active"] == true),
            Ok(true),
            "{answer:?}"
        );
    }
}
