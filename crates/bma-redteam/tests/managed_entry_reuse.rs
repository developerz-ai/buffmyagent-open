//! Attack: the app replays an entry it relayed: labelled for another version, a second time for
//! the same version (on the same replica, on the other, on a cold third, on both at once, and
//! after its candidate was swept), or with its outer org, secret or key id changed.
//!
//! Expected: refused (`X_SECRET_DECRYPT_FAILED` for another label, `X_BROKER_REQUEST_REPLAYED`
//! for a second seal, `X_SECRET_ENTRY_KEY_STALE` for another key id), and no refused seal leaves
//! a key object behind (104/25 step 1: `info` binds org, secret, version and key id; the entry
//! nonce is consumed by a create-only `consumed/<org>/<nonce>`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::key_store::names;
use bma_redteam::testing::*;
use serde_json::{Value, json};

mod managed_entry_reuse {
    use super::*;

    /// The seal answer's code, scanned for the canary.
    async fn seal(on: &Sidecar, body: &Value) -> Result<Value, String> {
        let answer = post_clean(on, "/v1/vault/seal", body, &canary(1)).await;
        match answer["status"].as_str() {
            Some("ok") => Ok(answer["result"].clone()),
            _ => Err(answer["code"].as_str().unwrap_or_default().to_owned()),
        }
    }

    fn data_keys(two: &TwoReplicas) -> Vec<String> {
        names(&two.a, "dk/")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn labelled_for_another_version() {
        let two = TwoReplicas::new();
        let entry = two.seal_body(address(1, 7, 1), &plain(&canary(1), two.now()));
        for version in [2_u64, 3, 1 << 40] {
            let mut relabelled = entry.clone();
            relabelled["version"] = json!(version);
            for replica in [&two.a, &two.b] {
                assert_eq!(
                    seal(replica, &relabelled).await.unwrap_err(),
                    "X_SECRET_DECRYPT_FAILED"
                );
            }
        }
        assert!(data_keys(&two).is_empty(), "a refused seal wrote a key");
        // The genuine label still seals once: nothing above consumed the entry.
        assert!(seal(&two.a, &entry).await.is_ok());
        let mut later = entry.clone();
        later["version"] = json!(2);
        assert_eq!(
            seal(&two.b, &later).await.unwrap_err(),
            "X_SECRET_DECRYPT_FAILED"
        );
        assert_eq!(data_keys(&two).len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn twice_for_the_same_version_on_any_replica() {
        let two = TwoReplicas::new();
        let entry = two.seal_body(address(1, 7, 1), &plain(&canary(1), two.now()));
        seal(&two.a, &entry).await.unwrap();
        let cold = two.replica("replica-c");
        for replica in [&two.a, &two.b, &cold] {
            assert_eq!(
                seal(replica, &entry).await.unwrap_err(),
                "X_BROKER_REQUEST_REPLAYED"
            );
        }
        assert_eq!(
            data_keys(&two).len(),
            1,
            "a replay wrote a second candidate"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn twice_at_once_on_both_replicas() {
        let two = TwoReplicas::new();
        let entry = two.seal_body(address(1, 7, 1), &plain(&canary(1), two.now()));
        let (on_a, on_b) = tokio::join!(seal(&two.a, &entry), seal(&two.b, &entry));
        let won = [&on_a, &on_b].iter().filter(|r| r.is_ok()).count();
        assert_eq!(won, 1, "{on_a:?} {on_b:?}");
        let lost = [on_a, on_b].into_iter().find_map(Result::err).unwrap();
        assert_eq!(lost, "X_BROKER_REQUEST_REPLAYED");
        assert_eq!(data_keys(&two).len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn again_after_its_candidate_was_swept() {
        let two = TwoReplicas::new();
        let at = address(1, 7, 1);
        let entry = two.seal_body(at, &plain(&canary(1), two.now()));
        seal(&two.a, &entry).await.unwrap();
        two.world.clock.advance(601);
        let swept = two
            .b
            .outcome("/v1/vault/sweep", &json!({ "org": at.org }))
            .await
            .unwrap();
        assert_eq!(swept["data_keys"], 1, "{swept}");
        assert!(data_keys(&two).is_empty());
        assert_eq!(
            seal(&two.b, &entry).await.unwrap_err(),
            "X_BROKER_REQUEST_REPLAYED"
        );
        assert!(data_keys(&two).is_empty(), "the swept entry sealed again");
        let consumed = names(&two.a, &format!("consumed/{}/", at.org));
        assert_eq!(consumed.len(), 1, "the nonce record went with the sweep");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn with_outer_fields_changed() {
        let two = TwoReplicas::new();
        let entry = two.seal_body(address(1, 7, 1), &plain(&canary(1), two.now()));
        let changes = [
            (
                "org",
                json!(address(2, 7, 1).org),
                "X_SECRET_DECRYPT_FAILED",
            ),
            (
                "secret",
                json!(address(1, 8, 1).secret),
                "X_SECRET_DECRYPT_FAILED",
            ),
            (
                "key_id",
                json!("entry-of-the-app"),
                "X_SECRET_ENTRY_KEY_STALE",
            ),
        ];
        for (field, value, code) in changes {
            let mut changed = entry.clone();
            changed[field] = value;
            for replica in [&two.a, &two.b] {
                assert_eq!(seal(replica, &changed).await.unwrap_err(), code, "{field}");
            }
        }
        assert!(data_keys(&two).is_empty(), "a refused seal wrote a key");
        assert!(
            names(&two.a, "consumed/").is_empty(),
            "a refused seal spent the nonce"
        );
        assert!(
            seal(&two.a, &entry).await.is_ok(),
            "the genuine entry was spent by a refusal"
        );
    }
}
