//! The registry finds what is linked in, and a stub answers `X_HELPER_UNSUPPORTED`.

use std::path::PathBuf;
use std::sync::{Arc, Weak};

use bma_capability::{
    BoxFuture, Cancel, Capability, Ctx, Dirs, Host, Json, Refusal, Scope, Shutdown, Stopped,
    build_all, registered,
};
use bma_types::{Code, OrgId};

struct Echo;

impl Capability for Echo {
    fn handle<'a>(
        &'a self,
        _ctx: &'a Ctx<'a>,
        t: &'a str,
        mut body: Json,
    ) -> BoxFuture<'a, Result<Json, Refusal>> {
        Box::pin(async move {
            body.insert("t".into(), t.into());
            Ok(body)
        })
    }
}

bma_capability::register!("test-echo", ["test.echo"], |_scope| Ok(Arc::new(Echo)));

mod stub {
    bma_capability::unsupported!("test-stub", ["test.later"]);
}

fn scope() -> Scope {
    Scope {
        org: OrgId::from_u128(1),
        org_slug: "acme".into(),
        helper_id: "h".into(),
        dirs: Dirs {
            enrolment: PathBuf::from("target/none"),
            state: PathBuf::from("target/none"),
        },
        host: Weak::<Never>::new(),
    }
}

struct Never;

impl Host for Never {
    fn executor(&self, _: bma_types::ConnectionId) -> Arc<bma_exec::Executor> {
        unreachable!("no test here runs a call")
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

#[tokio::test]
async fn linked_registrations_are_found_sorted_and_answer() {
    let names: Vec<_> = registered().iter().map(|r| r.name).collect();
    assert_eq!(names, ["test-echo", "test-stub"]);
    assert_eq!(CAPABILITY, "test-echo");

    let scope = scope();
    let built = build_all(&scope).unwrap();
    let ctx = Ctx {
        scope: &scope,
        cancel: Cancel::never(),
    };
    let (echo, stub) = (&built[0].capability, &built[1].capability);
    let answer = echo.handle(&ctx, "test.echo", Json::new()).await.unwrap();
    assert_eq!(answer["t"], "test.echo");
    let refused = stub.handle(&ctx, "test.later", Json::new()).await;
    assert_eq!(refused.unwrap_err().code, Code::HelperUnsupported);
    assert_eq!(
        stub.shutdown(&Shutdown::Exit).await,
        Stopped::default(),
        "a stub holds nothing to stop"
    );
    assert!(scope.host().is_err(), "a torn-down enrolment has no host");
}

#[tokio::test]
async fn a_cancel_fires_once_and_never_does_not() {
    let (source, mut cancel) = Cancel::pair();
    assert!(!cancel.is_cancelled());
    source.cancel();
    cancel.cancelled().await;
    assert!(cancel.is_cancelled());

    let mut never = Cancel::never();
    let waited = tokio::time::timeout(std::time::Duration::from_millis(20), never.cancelled());
    assert!(waited.await.is_err());

    let (source, mut dropped) = Cancel::pair();
    drop(source);
    let waited = tokio::time::timeout(std::time::Duration::from_millis(20), dropped.cancelled());
    assert!(waited.await.is_err(), "a dropped source cancels nothing");
}
