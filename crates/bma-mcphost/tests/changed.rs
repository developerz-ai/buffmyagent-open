//! What the person changes at the machine while a server runs, or while its package is installed: it
//! reaches that server too, and not only the next one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// As `runners.rs`: servers are counted and cleaned up through `/proc`.
#![cfg(target_os = "linux")]

mod support;

use std::time::Duration;

use bma_capability::{Cancel, Capability, Ctx};
use bma_sandbox::Mode;
use serde_json::Value;
use support::kept::{Person, found, world};
use support::npm::{NpmFixture, pausing};
use support::*;

/// Something the person does.
type Does = fn(&Person);

/// Nobody calls it, and it must not go on with what the person took away.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_runs_is_stopped_once_the_person_allows_it_less() {
    let mut world = world();
    let (person, server) = (Person::of(&world), world.binary("normal"));
    let changes: [(Does, Does); 3] = [
        (|_| {}, |person| person.chooses(CONNECTION, Mode::Fs)),
        (|_| {}, |person| person.chooses(CONNECTION, Mode::FsNonet)),
        (Person::opens, Person::closes),
    ];
    for (at, (before, less)) in changes.into_iter().enumerate() {
        before(&person);
        world.warm(&server).await;
        let pid = world.mcp.servers().last().unwrap().pid();
        less(&person);
        let gone = procs::until(Duration::from_secs(10), || !procs::running(pid)).await;
        assert!(gone, "change {at}: it still runs");
        assert_eq!(world.mcp.probe().mcp_active, 0, "change {at}");
    }
}

/// It has not answered yet when it is stopped: that is no fault of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_stopped_while_it_starts_is_said_to_have_other_settings() {
    let mut world = World::with(
        bma_mcphost::PoolLimits {
            start_timeout: Duration::from_secs(30),
            ..test_limits()
        },
        |_| {},
    );
    let person = Person::of(&world);
    let body = list_body(CONNECTION, world.binary("never"));
    world.approve_sent("mcp.list", &body).await;
    let Value::Object(body) = body else {
        unreachable!()
    };
    let ctx = Ctx {
        scope: &world.scope,
        cancel: Cancel::never(),
    };
    let (ended, ()) = tokio::join!(world.mcp.handle(&ctx, "mcp.list", body), async {
        let runs = || !world.mcp.servers().is_empty();
        assert!(procs::until(Duration::from_secs(10), runs).await);
        person.chooses(CONNECTION, Mode::Fs);
    });
    let refused = ended.unwrap_err();
    assert_eq!(refused.cause.as_deref(), Some("settings_changed"));
    assert_eq!(world.mcp.probe().mcp_active, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_runs_goes_on_while_it_is_allowed_no_less() {
    let mut world = world();
    let (person, server) = (Person::of(&world), world.binary("normal"));
    person.chooses(CONNECTION, Mode::Fs);
    world.warm(&server).await;
    let pid = world.mcp.servers().last().unwrap().pid();
    person.chooses(CONNECTION, Mode::None);
    person.opens();
    person.chooses("0192f0c0-3333-7000-8000-0000000000ff", Mode::FsNonet);
    // Longer than twice the time in which it would be stopped.
    let gone = procs::until(Duration::from_secs(5), || !procs::running(pid)).await;
    assert!(!gone);
}

/// An install takes minutes, and the person has the time to change their mind.
#[tokio::test(flavor = "multi_thread")]
async fn what_the_person_says_while_a_package_is_installed_counts_for_its_first_start() {
    let changes: [(Does, &str); 2] = [
        (|person| person.chooses(CONNECTION, Mode::Fs), "fs"),
        (Person::closes, "fs"),
    ];
    for (at, (less, kept)) in changes.into_iter().enumerate() {
        let mut world = world();
        let person = Person::of(&world);
        if at == 1 {
            person.chooses(CONNECTION, Mode::Fs);
            person.opens();
        }
        let mut package = NpmFixture::new(&world);
        std::fs::copy(&world.server, package.fix.join("package/server.sh")).unwrap();
        package.pack();
        let paused = pausing(&world, "npm", "ci*");
        let server = package.server(false);
        let meanwhile = paused.during(async { less(&person) });
        tokio::join!(world.warm(&server), meanwhile);
        assert_eq!(found(&world), kept, "change {at}");
    }
}
