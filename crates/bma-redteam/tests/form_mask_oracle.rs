//! Attack: the app (or an agent through it) uses what the sidecar answers about a sealed field
//! as an oracle for its value: it seals values of length 4, 8, 19, 20 and 64 with different
//! endings and compares the seal answers, then reads the display route for each.
//!
//! Expected (plan 104 slice 27, "Tests to add", `form_mask_oracle`, the sidecar's half): the
//! display envelope has the same size whatever the value, the display route answers the last 4
//! characters of a `token` of 20 characters or more and null for a shorter one, nothing for any
//! other field type, and nothing once the version is retired or for another org, secret or
//! version. A value of 1 character does not seal. The mask an agent reads
//! (`{"set": true, "masked": "••••••", "updated": …}`) is the app's constant, built from its
//! row's metadata: that half of the row is the app's test.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::forms::{BEARER_RULE, TestField, activate, form, seal, sealed_fields};
use bma_redteam::testing::*;
use bma_vault::managed::FieldType;
use serde_json::{Value, json};

mod form_mask_oracle {
    use super::*;

    /// A value of `length` characters that ends in `ending`, of plain letters.
    fn value(length: usize, ending: &str) -> Vec<u8> {
        let mut text = "plainwordsonly".repeat(8);
        text.truncate(length - ending.len());
        (text + ending).into_bytes()
    }

    fn display_body(at: bma_vault::managed::ManagedAddress, sealed: &Value) -> Value {
        json!({
            "org": at.org, "secret": at.secret, "version": at.version,
            "display_sealed": sealed["display_sealed"],
        })
    }

    /// Seals and activates a form with one `token` field and one `password` field.
    async fn sealed_with(two: &TwoReplicas, secret: u128, token: &[u8], other: &[u8]) -> Value {
        let at = address(1, secret, 1);
        let fields: [TestField<'_>; 2] = [
            ("api_key", "API key", FieldType::Token, Some(token)),
            ("password", "Password", FieldType::Password, Some(other)),
        ];
        let sealed = seal(two, &two.a, at, &form(&fields, BEARER_RULE, two.now()))
            .await
            .unwrap();
        activate(&two.a, at, &sealed).await;
        sealed
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_display_answers_say_only_the_last_four_of_a_long_token() {
        let two = TwoReplicas::new();
        let cases: [(usize, &str, Option<&str>); 7] = [
            (8, "wxyz", None),
            (12, "wxyz", None),
            (19, "wxyz", None),
            (20, "wxyz", Some("wxyz")),
            (20, "qrst", Some("qrst")),
            (64, "wxyz", Some("wxyz")),
            (64, "0123", Some("0123")),
        ];
        let mut sizes = Vec::new();
        for (secret, (length, ending, shown)) in (10u128..).zip(cases) {
            // The password is as long as the token and ends the same way: nothing of it shows.
            let token = value(length, ending);
            let sealed = sealed_with(&two, secret, &token, &value(length.max(20), ending)).await;
            sizes.push(sealed["display_sealed"].as_str().unwrap().len());
            let at = address(1, secret, 1);
            for replica in [&two.a, &two.b] {
                let answer = replica
                    .outcome("/v1/vault/display", &display_body(at, &sealed))
                    .await;
                let expected = json!({ "fields": { "api_key": shown } });
                assert_eq!(answer, Ok(expected), "{length} characters ending {ending}");
            }
            // The seal's own answer names sizes and digests of ciphertext only.
            let keys: Vec<&String> = sealed.as_object().unwrap().keys().collect();
            assert_eq!(
                keys,
                [
                    "aad_sha256",
                    "display_sealed",
                    "dk_id",
                    "envelope",
                    "version"
                ]
            );
        }
        sizes.dedup();
        assert_eq!(
            sizes.len(),
            1,
            "the display envelope's size follows the value: {sizes:?}"
        );
    }

    #[test]
    fn a_value_under_eight_characters_does_not_seal() {
        for length in 1..8 {
            let short = value(length, "");
            let fields: [TestField<'_>; 1] =
                [("api_key", "API key", FieldType::Token, Some(&short))];
            let refused = sealed_fields(&fields, BEARER_RULE, None).err();
            assert_eq!(
                refused.map(|code| code.as_str()),
                Some("X_SECRET_VALUE_INVALID")
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_display_envelope_opens_for_its_active_version_only() {
        let two = TwoReplicas::new();
        let first = sealed_with(&two, 7, &value(24, "wxyz"), &value(24, "wxyz")).await;
        let at = address(1, 7, 1);
        let body = display_body(at, &first);
        // Another org, secret or version: the app relabels what it stores.
        for (what, change) in [
            ("org", json!({ "org": address(2, 7, 1).org })),
            ("secret", json!({ "secret": address(1, 8, 1).secret })),
            ("version", json!({ "version": 2 })),
        ] {
            let mut moved = body.clone();
            for (key, value) in change.as_object().unwrap() {
                moved[key] = value.clone();
            }
            let answer = two.a.outcome("/v1/vault/display", &moved).await;
            assert!(answer.is_err(), "{what}: {answer:?}");
        }
        // Version 2 is entered: from its activation, version 1 shows nothing on either replica.
        let next = address(1, 7, 2);
        let token = value(24, "mnop");
        let fields: [TestField<'_>; 2] = [
            ("api_key", "API key", FieldType::Token, Some(&token)),
            ("password", "Password", FieldType::Password, Some(&token)),
        ];
        let second = seal(&two, &two.b, next, &form(&fields, BEARER_RULE, two.now()))
            .await
            .unwrap();
        // A candidate shows nothing either: it is not the pointer's.
        let early = two
            .a
            .outcome("/v1/vault/display", &display_body(next, &second))
            .await;
        assert_eq!(early, Err("X_SECRET_REVOKED".to_owned()));
        activate(&two.b, next, &second).await;
        for replica in [&two.a, &two.b] {
            let old = replica.outcome("/v1/vault/display", &body).await;
            assert_eq!(old, Err("X_SECRET_REVOKED".to_owned()), "{}", replica.name);
            let new = replica
                .outcome("/v1/vault/display", &display_body(next, &second))
                .await;
            assert_eq!(new, Ok(json!({ "fields": { "api_key": "mnop" } })));
        }
    }
}
