//! The local gate in process, no database needed: the gate runs before anything is dialled.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use bma_capability::Cancel;
use bma_daemon::dispatch::handle;
use bma_vault::hpke::Decapsulator;
use serde_json::Value;
use support::exec::{CONNECTION, sql_exec, sql_login, writers};
use support::{ORG_A, ORG_B, World, frame};

async fn exec(ctx: &std::sync::Arc<bma_daemon::EnrolmentCtx>, body: Value) -> Value {
    let reply = handle(ctx, frame("exec", body), Cancel::never()).await;
    assert_eq!(reply["ok"], true, "{reply}");
    reply["body"].clone()
}

#[tokio::test]
async fn destructive_sql_with_no_proof_is_refused_as_missing_at_once() {
    let world = World::new();
    let material = world.seed("acme", ORG_A, Vec::new(), Some(&writers()));
    let vault = *material.keys().unwrap().vault.public_key();
    let ctx = world.open("acme");
    let item = sql_login(ORG_A, &vault, 1, "app", "app", "not-a-real-password-001");
    let started = std::time::Instant::now();
    let result = exec(
        &ctx,
        sql_exec(ORG_A, item.clone(), 1, "DROP TABLE accounts", true),
    )
    .await;
    // At once: no wait for an approval that cannot come. Generous for a loaded machine; the
    // refusal's code and cause are the contract.
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(result["code"], "X_HELPER_APPROVAL_REFUSED", "{result}");
    assert_eq!(result["cause"], "no_approver");

    // A client token that says attended and confirmed still needs an approver to exist here.
    let mut consented = sql_exec(ORG_A, item, 1, "DROP TABLE accounts", true);
    consented["consent"] = serde_json::json!({ "attended": true, "confirmed_by_user": true });
    let result = exec(&ctx, consented).await;
    assert_eq!(result["code"], "X_HELPER_APPROVAL_REFUSED");
}

#[tokio::test]
async fn with_a_pinned_approver_the_reason_is_missing() {
    let world = World::new();
    let key = support::approver(3);
    let pins = vec![support::pin(&key, "phone-1", bma_approval::Tier::High)];
    let material = world.seed("acme", ORG_A, pins, Some(&writers()));
    let vault = *material.keys().unwrap().vault.public_key();
    let ctx = world.open("acme");
    let item = sql_login(ORG_A, &vault, 1, "app", "app", "not-a-real-password-001");
    let result = exec(&ctx, sql_exec(ORG_A, item, 1, "DELETE FROM accounts", true)).await;
    assert_eq!(result["code"], "X_HELPER_APPROVAL_REFUSED", "{result}");
    assert_eq!(result["cause"], "missing");
}

#[tokio::test]
async fn a_read_runs_on_the_local_executor_only_when_marked() {
    let world = World::new();
    let material = world.seed("acme", ORG_A, Vec::new(), Some(&writers()));
    let vault = *material.keys().unwrap().vault.public_key();
    let ctx = world.open("acme");
    let item = sql_login(ORG_A, &vault, 1, "app", "app", "not-a-real-password-001");
    let result = exec(&ctx, sql_exec(ORG_A, item.clone(), 1, "SELECT 1", false)).await;
    assert_eq!(result["code"], "X_HOST_PRIVATE_ADDRESS", "{result}");
    // The person's mark, sealed with the enrolment's key through the daemon's trust files.
    let id = CONNECTION.parse().unwrap();
    bma_egress::local::add(&ctx.dirs.enrolment, id, &["127.0.0.1".to_owned()]).unwrap();
    let result = exec(&ctx, sql_exec(ORG_A, item, 1, "SELECT 1", false)).await;
    assert_ne!(result["code"], "X_HOST_PRIVATE_ADDRESS", "{result}");
    assert_ne!(result["code"], "X_SECRET_DECRYPT_FAILED", "{result}");
}

#[tokio::test]
async fn another_orgs_request_or_item_never_opens() {
    let world = World::new();
    let a = world.seed("acme", ORG_A, Vec::new(), Some(&writers()));
    let b = world.seed("bravo", ORG_B, Vec::new(), Some(&writers()));
    let (vault_a, vault_b) = (
        *a.keys().unwrap().vault.public_key(),
        *b.keys().unwrap().vault.public_key(),
    );
    let ctx_a = world.open("acme");
    // Org B's request on org A's tunnel: refused before any secret is opened.
    let item_b = sql_login(ORG_B, &vault_b, 1, "app", "app", "not-a-real-password-001");
    let result = exec(
        &ctx_a,
        sql_exec(ORG_B, item_b.clone(), 1, "SELECT 1", false),
    )
    .await;
    assert_eq!(result["code"], "X_BROKER_REQUEST_INVALID");
    // Org A's request carrying B's wrap (B's vault, B's org): does not decrypt.
    let result = exec(&ctx_a, sql_exec(ORG_A, item_b, 1, "SELECT 1", false)).await;
    assert_eq!(result["code"], "X_SECRET_DECRYPT_FAILED", "{result}");
    // An item of org A wrapped to B's vault key: does not decrypt on A either.
    let item = sql_login(ORG_A, &vault_b, 1, "app", "app", "not-a-real-password-001");
    let result = exec(&ctx_a, sql_exec(ORG_A, item, 1, "SELECT 1", false)).await;
    assert_eq!(result["code"], "X_SECRET_DECRYPT_FAILED", "{result}");
    let _ = vault_a;
}

#[tokio::test]
async fn no_trusted_writer_means_nothing_decrypts() {
    let world = World::new();
    let material = world.seed("acme", ORG_A, Vec::new(), None);
    let vault = *material.keys().unwrap().vault.public_key();
    let ctx = world.open("acme");
    let item = sql_login(ORG_A, &vault, 1, "app", "app", "not-a-real-password-001");
    let result = exec(&ctx, sql_exec(ORG_A, item, 1, "SELECT 1", false)).await;
    assert_eq!(result["code"], "X_SECRET_DECRYPT_FAILED");
}

#[tokio::test]
async fn an_oauth_body_of_another_org_is_refused() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    for t in ["oauth.exchange", "oauth.refresh", "oauth.forget"] {
        for org in [serde_json::json!(ORG_B), serde_json::json!(null)] {
            let body = serde_json::json!({ "v": 1, "org": org, "attempt": "a" });
            let reply = handle(&ctx, frame(t, body), Cancel::never()).await;
            assert_eq!(reply["code"], "X_BROKER_REQUEST_INVALID", "{t}: {reply}");
            assert_eq!(reply["body"]["meta"]["field"], "org", "{t}: {reply}");
        }
    }
    // Its own org passes this check and reaches the executor's own parse.
    let body = serde_json::json!({ "v": 1, "org": ORG_A, "attempt": "a" });
    let reply = handle(&ctx, frame("oauth.forget", body), Cancel::never()).await;
    assert_ne!(reply["body"]["meta"]["field"], "org", "{reply}");
}

#[tokio::test]
async fn an_ungated_request_id_is_a_replay_after_a_restart() {
    let world = World::new();
    let material = world.seed("acme", ORG_A, Vec::new(), Some(&writers()));
    let vault = *material.keys().unwrap().vault.public_key();
    let item = sql_login(ORG_A, &vault, 1, "app", "app", "not-a-real-password-001");
    let call = sql_exec(ORG_A, item, 1, "SELECT 1", false);
    let ctx = world.open("acme");
    let first = exec(&ctx, call.clone()).await;
    assert_ne!(first["code"], "X_BROKER_REQUEST_REPLAYED", "{first}");
    drop(ctx);
    let restarted = world.open("acme");
    let again = exec(&restarted, call).await;
    assert_eq!(again["code"], "X_BROKER_REQUEST_REPLAYED", "{again}");
}

#[tokio::test]
async fn an_exp_past_the_ceiling_is_refused_and_writes_nothing() {
    let world = World::new();
    let material = world.seed("acme", ORG_A, Vec::new(), Some(&writers()));
    let vault = *material.keys().unwrap().vault.public_key();
    let item = sql_login(ORG_A, &vault, 1, "app", "app", "not-a-real-password-001");
    let mut call = sql_exec(ORG_A, item, 1, "SELECT 1", false);
    let ctx = world.open("acme");
    let fine = call["exp"].clone();
    let ceiling = bma_daemon::admit::MAX_AHEAD + bma_approval::ledger::CLOCK_SKEW;
    call["exp"] = (support::exec::now() + ceiling + 60).into();
    let far = exec(&ctx, call.clone()).await;
    assert_eq!(
        (far["code"].as_str(), far["cause"].as_str()),
        (Some("X_BROKER_REQUEST_INVALID"), Some("exp")),
        "{far}"
    );
    call["exp"] = fine;
    let again = exec(&ctx, call).await;
    assert_ne!(again["code"], "X_BROKER_REQUEST_REPLAYED", "{again}");
    assert_ne!(again["cause"], "exp", "{again}");
}

#[tokio::test]
async fn a_request_the_executor_refused_can_be_sent_again_corrected_under_its_id() {
    let world = World::new();
    let material = world.seed("acme", ORG_A, Vec::new(), Some(&writers()));
    let vault = *material.keys().unwrap().vault.public_key();
    let item = sql_login(ORG_A, &vault, 1, "app", "app", "not-a-real-password-001");
    let mut call = sql_exec(ORG_A, item, 1, "SELECT 1", false);
    let ctx = world.open("acme");
    let good = call["nonce"].clone();
    call["nonce"] = "short".into();
    let bad = exec(&ctx, call.clone()).await;
    assert_eq!(bad["code"], "X_BROKER_REQUEST_INVALID", "{bad}");
    call["nonce"] = good;
    let corrected = exec(&ctx, call.clone()).await;
    assert_ne!(
        corrected["code"], "X_BROKER_REQUEST_REPLAYED",
        "{corrected}"
    );
    assert_ne!(corrected["code"], "X_BROKER_REQUEST_INVALID", "{corrected}");
    // Admitted once: a replay now, and after a restart.
    let replayed = exec(&ctx, call.clone()).await;
    assert_eq!(replayed["code"], "X_BROKER_REQUEST_REPLAYED", "{replayed}");
    drop(ctx);
    let restarted = world.open("acme");
    let after = exec(&restarted, call).await;
    assert_eq!(after["code"], "X_BROKER_REQUEST_REPLAYED", "{after}");
}
