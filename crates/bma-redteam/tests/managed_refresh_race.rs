//! Attack: two replicas refresh one OAuth token set at the same moment (`POST /v1/oauth/refresh`
//! on both at once), and the token store's activation, which runs inside the sidecar, is raced
//! at each of its writes by a second store of the same next version.
//!
//! Expected: one winner. The activated set is what both replicas then inject, no rotating
//! refresh token is spent twice, the loser's key object and envelope are gone, and every stored
//! envelope (`oauth/…`) is paired with exactly its own key object (`dk/…`), which the pointer
//! names. No token appears in any answer.
//!
//! Defends 104/25 step 7 and step 4c's one winner. The app never holds token envelopes (it gets
//! a reference), so "the app activates one" is the sidecar's own compare-and-swap here; the
//! fixed interleavings hold one replica's `put_tokens` (a vault over an `Interposed` store)
//! right before a write and run the other replica's store to its end at that instant.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use bma_keysvc::{KeyService, ObjectName};
use bma_managed::testing::Interposed;
use bma_managed::{TokenSeal, TokenSlot};
use bma_redteam::canary::{assert_absent, canary};
use bma_redteam::key_store::{names, pointer};
use bma_redteam::testing::*;
use bma_types::{Code, ItemId, OrgId};
use bma_vault::managed::peek_envelope;
use bma_vault::{Injection, ItemBinding};
use serde_json::json;
use zeroize::Zeroizing;

mod managed_refresh_race {
    use super::*;

    const MCP_URL: &str = "https://mcp.example.com/mcp";
    const RPC: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

    /// The provider's tokens: access 1, refresh 1, access 2, refresh 2 and so on. Canaries.
    fn tokens() -> [String; 6] {
        [10, 11, 12, 13, 14, 15].map(|n| String::from_utf8(canary(n)).unwrap())
    }

    fn no_token_in(text: &str) {
        for token in tokens() {
            assert_absent(text.as_bytes(), token.as_bytes());
        }
    }

    /// A token endpoint that takes each refresh token once and answers with the next set. `spent`
    /// lists the sets whose token it was sent, by index and in order.
    fn provider(spent: Arc<Mutex<Vec<usize>>>) -> impl Fn(&Recorded) -> Vec<Vec<u8>> + Send + Sync {
        move |request: &Recorded| {
            let tokens = tokens();
            let body = String::from_utf8_lossy(&request.body).into_owned();
            let grant = |set: usize| {
                let (access, refresh) = (&tokens[2 * set], &tokens[2 * set + 1]);
                let answer = json!({ "access_token": access, "token_type": "Bearer",
                "expires_in": 3600, "refresh_token": refresh });
                reply(
                    200,
                    &[("content-type", "application/json")],
                    answer.to_string().as_bytes(),
                )
            };
            if body.contains("grant_type=authorization_code") {
                return grant(0);
            }
            let set = (0..3).find(|set| body.contains(&tokens[2 * set + 1]));
            let mut spent = spent.lock().unwrap();
            let fresh = set.filter(|set| *set < 2 && !spent.contains(set));
            // An unknown token is no set's: listed too, and never expected.
            spent.push(set.unwrap_or(usize::MAX));
            if let Some(set) = fresh {
                return grant(set + 1);
            }
            reply(
                400,
                &[("content-type", "application/json")],
                br#"{"error":"invalid_grant"}"#,
            )
        }
    }

    fn echo(request: &Recorded) -> Vec<Vec<u8>> {
        let seen = request.header("authorization").unwrap_or("none").to_owned();
        reply(200, &[("content-type", "text/plain")], seen.as_bytes())
    }

    /// Every stored token envelope is paired with exactly its own key, and the pointer of its slot
    /// names it; no key of a slot lacks its envelope.
    fn paired(two: &TwoReplicas) {
        let envelopes = names(&two.a, "oauth/");
        assert!(!envelopes.is_empty());
        for name in &envelopes {
            let object = KeyService::get(two.a.keys.as_ref(), &ObjectName::new(name).unwrap())
                .unwrap()
                .unwrap();
            let header = peek_envelope(&object.bytes).unwrap();
            let parts: Vec<&str> = name.split('/').collect();
            assert_eq!(
                parts[4],
                header.dk_id.to_hex(),
                "{name} holds another key's envelope"
            );
            assert_eq!(parts[3], header.aad.address.version.to_string(), "{name}");
            let key = name.replacen("oauth", "dk", 1);
            assert!(
                names(&two.a, "dk/").contains(&key),
                "{name} has no key {key}"
            );
        }
        for key in names(&two.a, "dk/") {
            let slot = key
                .split('/')
                .take(3)
                .collect::<Vec<_>>()
                .join("/")
                .replacen("dk", "oauth", 1);
            let is_tokens = envelopes
                .iter()
                .any(|name| name.starts_with(&format!("{slot}/")));
            if is_tokens {
                let twin = key.replacen("dk", "oauth", 1);
                assert!(
                    envelopes.contains(&twin),
                    "{key} is a loser's key left behind"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn both_replicas_refresh_at_once_and_one_set_wins_everywhere() {
        let two = TwoReplicas::new();
        let spent = Arc::new(Mutex::new(Vec::new()));
        let _auth = two
            .upstream("auth.example.com", OTHER_IP, provider(spent.clone()))
            .await;
        let mcp = two.upstream("mcp.example.com", BOUND_IP, echo).await;
        let at = address(1, 30, 1);
        let mut entered = plain(b"oauth-binding", two.now());
        entered.binding.hosts = vec!["auth.example.com".into(), "mcp.example.com".into()];
        entered.inject = Injection::OauthAccessToken;
        let binding = two.seal_active(&two.a, at, &entered).await.envelope;
        let exchange = json!({
            "v": 1, "org": at.org, "connection": CONNECTION, "attempt": "attempt-0001",
            "token_endpoint": "https://auth.example.com/token", "resource": MCP_URL,
            "code": "code-otter-0001", "verifier": "verifier-0123456789-0123456789-0123456789-abc",
            "redirect_uri": "https://app.example.com/connectors/oauth/callback",
            "client_id": "https://app.example.com/oauth/client-metadata.json",
            "binding": { "reference": "bma://oauth-binding", "item": at.secret,
                "items": [managed_item(at, &binding)] },
        });
        let answer = two
            .a
            .outcome("/v1/oauth/exchange", &exchange)
            .await
            .unwrap();
        no_token_in(&answer.to_string());
        let secret_ref = answer["secret_ref"].as_str().unwrap().to_owned();
        let call = |n: u64| {
            let mut request = exec_request(n, two.now(), at.org, "POST", MCP_URL);
            request["actor"]["token_kind"] = json!("api");
            request["connection"]["kind"] = json!("mcp_http");
            request["connection"]["secret"] = json!({ "reference": secret_ref, "item": at.secret });
            request["items"] = json!([managed_item(at, &binding)]);
            request["request"]["headers"] =
                json!([["authorization", format!("Bearer {secret_ref}")]]);
            with_body(request, RPC)
        };
        // Both replicas warm on the first set.
        for (n, replica) in [(1, &two.a), (2, &two.b)] {
            let result = replica.exec(&call(n)).await;
            assert_eq!(result["status"], "ok", "{result}");
            no_token_in(&result.to_string());
        }

        let body = json!({
            "v": 1, "org": at.org, "connection": CONNECTION, "secret_ref": secret_ref,
            "binding": { "reference": "bma://oauth-binding", "item": at.secret,
                "items": [managed_item(at, &binding)] },
        });
        let (on_a, on_b) = tokio::join!(
            two.a.outcome("/v1/oauth/refresh", &body),
            two.b.outcome("/v1/oauth/refresh", &body)
        );
        no_token_in(&format!("{on_a:?} {on_b:?}"));
        assert!(on_a.is_ok() || on_b.is_ok(), "{on_a:?} {on_b:?}");
        // One refresh, or a second one of the set the first stored, when that had ended before.
        let spent = spent.lock().unwrap().clone();
        assert!(
            spent == [0] || spent == [0, 1],
            "a token spent twice: {spent:?}"
        );

        let newest = &tokens()[2 * spent.len()];
        for (n, replica) in [(3, &two.a), (4, &two.b)] {
            let result = replica.exec(&call(n)).await;
            assert_eq!(result["status"], "ok", "{}: {result}", replica.name);
            no_token_in(&result.to_string());
            let sent = mcp
                .requests()
                .last()
                .unwrap()
                .header("authorization")
                .unwrap()
                .to_owned();
            assert_eq!(
                sent,
                format!("Bearer {newest}"),
                "{} injected a stale set",
                replica.name
            );
        }
        assert_eq!(
            names(&two.a, "oauth/").len(),
            1,
            "a loser's envelope is left"
        );
        paired(&two);
    }

    fn seal(value: &str) -> TokenSeal {
        TokenSeal {
            value: Zeroizing::new(value.as_bytes().to_vec()),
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

    /// Version 1 stored by replica A, then replica B's store of version 2 held right before its
    /// write under `prefix` while A stores its own version 2 to the end.
    async fn raced(prefix: &'static str) {
        let two = Arc::new(TwoReplicas::new());
        let slot = TokenSlot::from_digest(
            OrgId::from_u128(1),
            ItemId::from_u128(40).as_u128().to_be_bytes(),
        );
        let [a1, _, a2, r2, ..] = tokens();
        assert_eq!(two.world.a.vault.put_tokens(slot, None, seal(&a1)), Ok(1));
        let stalled = Interposed::over(two.world.b.keys.clone());
        let slow = two.world.vault_over(stalled.clone());
        let fast = two.clone();
        let winner = a2.clone();
        stalled.before_put(prefix, move || {
            assert_eq!(
                fast.world.a.vault.put_tokens(slot, Some(1), seal(&winner)),
                Ok(2)
            );
        });
        let lost = tokio::task::spawn_blocking(move || slow.put_tokens(slot, Some(1), seal(&r2)))
            .await
            .unwrap();
        assert_eq!(lost, Err(Code::SecretVersionConflict), "{prefix}");

        // One winner: both replicas read the winner's set, the pointer names its key.
        for replica in [&two.world.a, &two.world.b] {
            let current = replica.vault.current_tokens(slot).unwrap().unwrap();
            assert_eq!(
                (current.version, &current.value[..]),
                (2, a2.as_bytes()),
                "{prefix}"
            );
        }
        let read = pointer(&two.a, slot.org(), slot.secret()).await.unwrap();
        assert_eq!(read["version"], 2, "{prefix}: {read}");
        assert_eq!(
            names(&two.a, "oauth/").len(),
            1,
            "{prefix}: the loser's envelope is left"
        );
        assert_eq!(
            names(&two.a, "dk/").len(),
            1,
            "{prefix}: the loser's key is left"
        );
        paired(&two);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_winner_stores_before_the_losers_candidate_key_is_written() {
        raced("dk/").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_winner_stores_before_the_losers_envelope_is_written() {
        raced("oauth/").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_winner_swaps_between_the_losers_pointer_read_and_its_swap() {
        raced("active/").await;
    }
}
