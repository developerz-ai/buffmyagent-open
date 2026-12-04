//! Attack: the compromised app goes after an upstream OAuth token set the sidecar holds in
//! custody. The managed secret a token set lives in has an id anyone can compute (SHA-256 of
//! the org, the connection and the reference name, `custody::slot`), so the app names that id
//! on the vault's own routes: it seals an entry of its own for the slot at the next version
//! and activates it (step d of an activation deletes every older key of the secret, the token
//! set's among them), abandons the slot's active key, and destroys the slot.
//!
//! Expected: every such call is refused `X_SECRET_REFERENCE_INVALID` before anything is read or
//! written, on both replicas, and the token set still reads back at the version it had. Only
//! the sidecar's own token store writes a slot; forgetting a token set goes through the
//! executor's `oauth.forget`, which the connection's owner asks for.
//!
//! Review round 2 (B8). Confidentiality held before (only the sidecar writes `oauth/…`): the
//! attack was on the integrity of custody.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_exec::oauth::TokenKey;
use bma_keysvc::KeyService;
use bma_managed::TokenSeal;
use bma_redteam::canary::canary;
use bma_redteam::testing::*;
use bma_sidecar::custody::slot;
use bma_types::{ConnectionId, OrgId};
use bma_vault::managed::ManagedAddress;
use bma_vault::{Injection, ItemBinding};
use serde_json::json;
use zeroize::Zeroizing;

mod managed_custody_slot {
    use super::*;

    fn token_set() -> TokenSeal {
        TokenSeal {
            value: Zeroizing::new(canary(21)),
            binding: ItemBinding {
                hosts: vec!["mcp.example.com".into()],
                ports: vec![443],
                allow_private: false,
                database: None,
            },
            inject: Injection::Bearer,
            tags: Vec::new(),
            entered_by: "0192f0c0-4444-7000-8000-000000000004".into(),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_app_cannot_seal_activate_abandon_or_destroy_over_a_token_set() {
        let two = TwoReplicas::new();
        let org = OrgId::from_u128(1);
        let key = TokenKey {
            org,
            connection: ConnectionId::from_u128(77),
            name: "github".into(),
        };
        // What the app computes too.
        let slot = slot(&key, 0).unwrap();
        assert_eq!(two.world.a.vault.put_tokens(slot, None, token_set()), Ok(1));
        let custody_key = KeyService::list(two.a.keys.as_ref(), "dk/").unwrap()[0]
            .name
            .as_str()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();
        // A candidate of another secret of the org, which the app holds an envelope of.
        let other = address(1, 7, 1);
        let sealed = two
            .seal(&two.a, other, &plain(&canary(23), two.now()))
            .await;
        let stored = || {
            let keys = two.a.keys.as_ref();
            let count = |prefix: &str| KeyService::list(keys, prefix).unwrap().len();
            (
                count("dk/"),
                count("oauth/"),
                count("active/"),
                count("abandoned/"),
            )
        };
        let before = stored();

        let refused = "X_SECRET_REFERENCE_INVALID";
        for replica in [&two.a, &two.b] {
            for version in [1, 2] {
                let at = ManagedAddress {
                    org,
                    secret: slot.secret(),
                    version,
                };
                // Its own entry for the slot: a real one, sealed as a browser seals it.
                let seal = two.seal_body(at, &plain(&canary(22), two.now()));
                let answer = replica.outcome("/v1/vault/seal", &seal).await;
                assert_eq!(answer.unwrap_err(), refused, "seal v{version}");
                // The other secret's envelope, renamed: the id is refused before the envelope
                // is looked at.
                let mut activate = activate_body(other, &sealed);
                activate["secret"] = json!(slot.secret());
                activate["version"] = json!(version);
                activate["expected"] = json!(version.checked_sub(1).filter(|v| *v > 0));
                let answer = replica.outcome("/v1/vault/activate", &activate).await;
                assert_eq!(answer.unwrap_err(), refused, "activate v{version}");
                let abandon = json!({
                    "org": org, "secret": slot.secret(), "version": version, "dk_id": custody_key
                });
                let answer = replica.outcome("/v1/vault/abandon", &abandon).await;
                assert_eq!(answer.unwrap_err(), refused, "abandon v{version}");
            }
            let destroy = json!({ "org": org, "secrets": [slot.secret()] });
            let answer = replica.outcome("/v1/vault/destroy", &destroy).await;
            assert_eq!(answer.unwrap_err(), refused, "destroy");
        }

        // Nothing of the slot moved, and the token set reads back on both replicas.
        assert_eq!(stored(), before);
        for replica in [&two.world.a, &two.world.b] {
            let current = replica.vault.current_tokens(slot).unwrap().unwrap();
            assert_eq!((current.version, &current.value[..]), (1, &canary(21)[..]));
        }
    }
}
