//! A pausing kill: later work answers `X_HELPER_PAUSED` until the person resumes at the machine.
//! A cloud `resume` changes nothing (signed `bma.resume.v1` statements are `108/08`, not built),
//! and the pause survives a restart of the enrolment. Plus the body rules of `kill`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use bma_capability::{Cancel, Host, KillScope, Shutdown};
use bma_daemon::control;
use bma_daemon::dispatch::handle;
use serde_json::{Value, json};
use support::{ORG_A, World, code, fixture, frame};

async fn send(ctx: &std::sync::Arc<bma_daemon::EnrolmentCtx>, t: &str, body: Value) -> Value {
    handle(ctx, frame(t, body), Cancel::never()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pausing_kill_holds_until_the_person_resumes_here_and_survives_a_restart() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    let answer = send(
        &ctx,
        "kill",
        json!({ "scope": "all", "pause": "pause-7", "by": "person-1" }),
    )
    .await;
    assert_eq!(answer["body"]["done"], true, "{answer}");
    assert_eq!(answer["body"]["paused"], "pause-7");
    for t in ["exec", "run.start", "chunk", "oauth.refresh"] {
        assert_eq!(
            code(&send(&ctx, t, json!({})).await),
            Some("X_HELPER_PAUSED"),
            "{t}"
        );
    }
    assert_eq!(send(&ctx, "ping", json!({})).await["ok"], true);
    assert!(bma_daemon::hello::hello_body(&ctx).paused);
    assert!(bma_daemon::hello::status_body(&ctx).paused);

    // A cloud resume, with no statement or a made-up one: refused, still paused.
    for body in [
        json!({}),
        json!({ "pause": "pause-7", "signature": "AAAA" }),
    ] {
        let reply = send(&ctx, "resume", body).await;
        assert_eq!(code(&reply), Some("X_HELPER_KEY_NOT_PINNED"), "{reply}");
        assert_eq!(ctx.paused().as_deref(), Some("pause-7"));
    }
    // A second kill without a pause does not lift it.
    let _ = send(&ctx, "kill", json!({ "scope": "all" })).await;
    assert_eq!(ctx.paused().as_deref(), Some("pause-7"));

    drop(ctx);
    let ctx = world.open("acme");
    assert_eq!(
        ctx.paused().as_deref(),
        Some("pause-7"),
        "a restart lifted the pause"
    );
    assert_eq!(
        code(&send(&ctx, "exec", json!({})).await),
        Some("X_HELPER_PAUSED")
    );

    // At the machine: `resume` on the socket.
    let answer = control::resume(std::slice::from_ref(&ctx), &[]);
    assert_eq!(answer["resumed"], json!(["acme"]));
    assert_eq!(ctx.paused(), None);
    assert_ne!(
        code(&send(&ctx, "exec", json!({})).await),
        Some("X_HELPER_PAUSED")
    );
    drop(ctx);
    assert_eq!(world.open("acme").paused(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_all_at_the_machine_kills_and_pauses_with_a_local_id() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    world.seed("bravo", support::ORG_B, Vec::new(), None);
    let (acme, bravo) = (world.open("acme"), world.open("bravo"));
    let both = [acme.clone(), bravo.clone()];
    let answer = control::stop_all(&both, &["--pause", "acme"]).await;
    assert_eq!(answer["done"], true, "{answer}");
    assert_eq!(answer["enrolments"].as_array().unwrap().len(), 1);
    assert!(acme.paused().unwrap().starts_with("local-"));
    assert_eq!(bravo.paused(), None, "the other enrolment was paused");
    let told = fixture::of(&acme.dirs.state).told.lock().unwrap().clone();
    assert_eq!(told, vec![Shutdown::Kill(KillScope::All)]);
    assert!(
        fixture::of(&bravo.dirs.state)
            .told
            .lock()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        control::stop_all(&both, &["nobody"]).await["code"],
        "X_HELPER_ENROLMENT_INVALID"
    );
    assert_eq!(control::resume(&both, &[])["resumed"], json!(["acme"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_outside_the_rules_stops_nothing_and_is_not_echoed() {
    let world = World::new();
    world.seed("acme", ORG_A, Vec::new(), None);
    let ctx = world.open("acme");
    let too_many: Vec<String> = (0..101).map(|n| format!("run-{n}")).collect();
    let bad = [
        json!({}),
        json!({ "scope": "everything" }),
        json!({ "scope": "all", "runs": ["a"] }),
        json!({ "runs": [] }),
        json!({ "scope": { "run": "../../etc" } }),
        json!({ "scope": "all", "pause": "has space" }),
        json!({ "scope": "all", "extra": true }),
        json!({ "scope": "all", "reason": "x".repeat(201) }),
        json!({ "scope": { "project": "p".repeat(65) } }),
    ];
    for body in bad {
        let reply = send(&ctx, "kill", body.clone()).await;
        assert_eq!(code(&reply), Some("X_HELPER_UNSUPPORTED"), "{body}");
        assert!(!reply.to_string().contains("etc") && !reply.to_string().contains("everything"));
    }
    let reply = send(&ctx, "kill", json!({ "runs": too_many })).await;
    assert_eq!(code(&reply), Some("X_HELPER_RUN_LIMIT"));
    assert_eq!(reply["body"]["meta"]["max"], "100");
    assert!(
        fixture::of(&ctx.dirs.state).told.lock().unwrap().is_empty(),
        "a refused kill stopped something"
    );
    assert_eq!(ctx.paused(), None);
    let hundred: Vec<String> = (0..100).map(|n| format!("run-{n}")).collect();
    let reply = send(&ctx, "kill", json!({ "runs": hundred })).await;
    assert_eq!(reply["body"]["items"].as_array().unwrap().len(), 100);
    assert_eq!(reply["body"]["done"], true);
}
