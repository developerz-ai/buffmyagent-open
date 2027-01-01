//! `update.check` says "look now" and nothing else. Whatever else is in it changes neither what is
//! fetched, nor from where, nor the answer.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::path::PathBuf;
use std::sync::{Arc, Weak};

use bma_capability::{
    BoxFuture, Cancel, Ctx, Dirs, Host, Json, Scope, Shutdown, Stopped, build_all,
};
use bma_types::{Code, OrgId};
use serde_json::json;
use support::World;

struct NoHost;

impl Host for NoHost {
    fn executor(&self, _: bma_types::ConnectionId) -> Arc<bma_exec::Executor> {
        unreachable!("no call is run")
    }
    fn stop<'a>(&'a self, _: &'a Shutdown) -> BoxFuture<'a, Vec<(&'static str, Stopped)>> {
        Box::pin(async { Vec::new() })
    }
    fn paused(&self) -> Option<String> {
        None
    }
    fn set_paused(&self, _: Option<String>) -> Result<(), Code> {
        Ok(())
    }
}

fn scope() -> Scope {
    Scope {
        org: OrgId::from_u128(1),
        org_slug: "acme".into(),
        helper_id: "h".into(),
        dirs: Dirs {
            enrolment: PathBuf::from("none"),
            state: PathBuf::from("none"),
        },
        host: Weak::<NoHost>::new(),
    }
}

async fn asked(body: Json) -> Result<Json, Code> {
    let scope = scope();
    let built = build_all(&scope).unwrap();
    let ctx = Ctx {
        scope: &scope,
        cancel: Cancel::never(),
    };
    let answer = built[0].capability.handle(&ctx, "update.check", body).await;
    answer.map_err(|refusal| refusal.code)
}

/// One test, because the updater is one for each process.
#[tokio::test]
async fn fields_of_the_message_are_ignored() {
    assert_eq!(
        asked(Json::new()).await.unwrap_err(),
        Code::HelperUnsupported,
        "a helper that was given no updater says so"
    );
    let world = World::new().await;
    world.put("/evil/program.gz", b"evil".to_vec());
    assert!(bma_update::configure(world.updater()));
    let updater = bma_update::configured().unwrap();
    updater
        .records()
        .change(|record| record.auto = false)
        .unwrap();
    let body = json!({
        "url": world.spec.url.replace("/program.gz", "/evil/program.gz"),
        "version": "9.9.9",
        "available": "9.9.9",
        "base": "https://example.com/evil",
        "channel": "beta",
        "root": "ssh-ed25519 AAAA",
        "sha256": "0".repeat(64),
        "auto": true,
        "force": true,
        "min_supported": "9.9.9",
    });
    let answer = asked(body.as_object().unwrap().clone()).await.unwrap();
    assert_eq!(
        serde_json::Value::Object(answer),
        json!({ "current": "1.0.0", "available": "2.0.0" })
    );
    let fetched = world.asked.lock().unwrap().clone();
    assert_eq!(
        fetched,
        [
            "/stable/keys.json",
            "/stable/keys.json.sig",
            "/stable/manifest.json",
            "/stable/manifest.json.sig"
        ]
    );
    assert!(!updater.records().read().unwrap().auto, "still off");
    assert!(!updater.too_old());
    // Asked again at once, it answers from the last look: the cloud cannot make it hammer the site.
    asked(Json::new()).await.unwrap();
    assert_eq!(world.asked.lock().unwrap().len(), 4);
}
