//! An install waits for the one before it and then takes minutes itself. What a start was admitted by
//! holds until its package's code runs and until its server starts, or neither happens. This file moves
//! the executor's clock.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// As `runners.rs`: servers are counted and cleaned up through `/proc`.
#![cfg(target_os = "linux")]

mod support;

use std::time::Duration;

use bma_capability::{Cancel, Capability, Ctx, Shutdown};
use bma_mcphost::local::{self, Allowed, Approval};
use bma_mcphost::pin::Runner;
use bma_sandbox::{Exception, Mode};
use bma_types::ConnectionId;
use bma_vault::Injection;
use serde_json::{Value, json};
use support::kept::Person;
use support::npm::{NpmFixture, marks, pausing};
use support::uv::building;
use support::*;

const OTHER: &str = "0192f0c0-5555-7000-8000-000000000001";

/// Where the start is when the person changes something.
#[derive(Clone, Copy, Debug, PartialEq)]
enum At {
    /// It waits for the install of another server.
    Queued,
    /// Its own install looks up what the package depends on.
    LooksUp,
    /// Its own install runs the scripts of the package.
    RunsScripts,
}

/// Something the person does with the server of [`CONNECTION`], and the cause it is refused with.
type Change = (fn(&Person, &Value), &'static str);

const SECRET: u8 = 6;
/// When the secret of the server expires. The clock of this binary moves past it.
const EXPIRES: u64 = NOW + 600;

/// A teammate's call of the server with a secret, on a connection its owner turned on for them.
fn ours(package: &NpmFixture) -> Value {
    let item = item_id(SECRET);
    let mut server = package.server(true);
    server["env"] = json!([{
        "name": "API_TOKEN", "reference": "bma://token", "item": item.to_string(),
        "expires_at": EXPIRES,
    }]);
    let mut body = call_body(CONNECTION, server, "hello");
    let marker = bma_exec::stdio_env::marker(CONNECTION.parse::<ConnectionId>().unwrap());
    let name = "API_TOKEN".into();
    let secret = canary();
    let inject = Injection::Env { name };
    body["items"] = json!([sealed(item, secret.as_bytes(), &[&marker], inject)]);
    body["actor"] = actor(MATE);
    body["exp"] = json!(EXPIRES + 100);
    body
}

fn obj(body: Value) -> serde_json::Map<String, Value> {
    match body {
        Value::Object(body) => body,
        _ => unreachable!(),
    }
}

fn grant(world: &World, on: bool) {
    let connection = CONNECTION.parse().unwrap();
    bma_egress::grants::set(&world.scope.dirs.enrolment, connection, on).unwrap();
}

/// Starts a package that runs scripts, and does `change` at `at`. Answers the cause of the refusal,
/// whether its scripts ran, and whether its server did.
async fn start(at: At, change: impl AsyncFn(&World, &Value)) -> (Option<String>, bool, bool) {
    set_exec_now(NOW);
    let mut world = World::new();
    grant(&world, true);
    let mut package = NpmFixture::new(&world);
    let started = marks(&world).join("started");
    // Where it lies says which of the two installs it is of.
    let marks = format!("#!/bin/sh\necho \"$0\" >> '{}'\n", started.display());
    let text = support::fake::SERVER.replacen("#!/bin/sh\n", &marks, 1);
    std::fs::write(package.fix.join("package/server.sh"), text).unwrap();
    package.pack();
    // The scripts are told by what `npm` was run with: its log lies outside of the install.
    let log = Exception::Write(package.log.clone());
    let log = Allowed::new(CONNECTION.parse().unwrap(), log);
    assert!(local::allow(&world.scope.dirs.enrolment, log).unwrap());

    let (ours, theirs) = (ours(&package), list_body(OTHER, package.server(false)));
    world.approve_sent("mcp.call", &ours).await;
    world.approve_sent("mcp.list", &theirs).await;
    // Before `npm` waits: resolving has run it too.
    std::fs::remove_file(&package.log).unwrap();
    let paused = pausing(
        &world,
        "npm",
        match at {
            At::Queued => "ci*--ignore-scripts*",
            At::LooksUp => "install*",
            At::RunsScripts => "ci*",
        },
    );
    let ctx = Ctx {
        scope: &world.scope,
        cancel: Cancel::never(),
    };
    let server = ours["server"].clone();
    let first = async {
        if at == At::Queued {
            // It may be refused as well: the person can turn the whole runner off.
            let _ = world.mcp.handle(&ctx, "mcp.list", obj(theirs)).await;
        }
    };
    let second = async {
        if at == At::Queued {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        world.mcp.handle(&ctx, "mcp.call", obj(ours)).await
    };
    let meanwhile = paused.during(async {
        // Ours is in the queue by then.
        tokio::time::sleep(Duration::from_millis(600)).await;
        change(&world, &server).await;
    });
    let ((), ended, ()) = tokio::join!(first, second, meanwhile);
    let scripts = package
        .calls()
        .into_iter()
        .any(|call| call.starts_with("ci") && !call.contains("--ignore-scripts"));
    for server in world.mcp.servers() {
        world.cleanup.session(server.pid());
    }
    let refused = ended.err().map(|refused| {
        let code = format!("{:?}", refused.code);
        refused.cause.map_or(code, |cause| cause.to_string())
    });
    let started = std::fs::read_to_string(started).unwrap_or_default();
    let started = started.contains("-scripts/");
    (refused, scripts, started)
}

#[tokio::test(flavor = "multi_thread")]
async fn with_nothing_changed_the_scripts_run_and_the_server_starts() {
    for at in [At::Queued, At::LooksUp, At::RunsScripts] {
        assert_eq!(
            start(at, async |_, _| {}).await,
            (None, true, true),
            "{at:?}"
        );
    }
}

/// Ends each start at every moment by `change`.
async fn refuses(change: impl AsyncFn(&World, &Value), cause: &str) {
    for at in [At::Queued, At::LooksUp, At::RunsScripts] {
        let ended = start(at, &change).await;
        let ran = at == At::RunsScripts;
        assert_eq!(ended, (Some(cause.into()), ran, false), "{at:?} {cause}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_the_person_takes_back_runs_no_script_and_starts_no_server() {
    let changes: [Change; 4] = [
        (
            |person, _| person.chooses(CONNECTION, Mode::FsNonet),
            "mode_install_scripts",
        ),
        (
            |person, _| {
                let connection = CONNECTION.parse().unwrap();
                assert!(local::remove_pins(&person.settings, connection).unwrap());
            },
            "not_approved_here",
        ),
        (
            |person, server| {
                // The same package, with other dependencies.
                let connection = CONNECTION.parse().unwrap();
                let spec = serde_json::from_value(server.clone()).unwrap();
                let other = Approval::of(connection, &spec, Some("ab".repeat(32)));
                assert!(local::remove_pins(&person.settings, connection).unwrap());
                assert!(local::add_pin(&person.settings, &other).unwrap());
            },
            "lock_changed",
        ),
        (
            |person, _| {
                assert!(local::set_runner(&person.settings, Runner::Npx, false).unwrap());
            },
            "runner_off",
        ),
    ];
    for (change, cause) in changes {
        let change = async |world: &World, server: &Value| change(&Person::of(world), server);
        refuses(change, cause).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_teammate_the_owner_shut_out_runs_no_script_and_starts_no_server() {
    let off = async |world: &World, _: &Value| grant(world, false);
    refuses(off, "owner_pc_off").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_secret_or_a_call_that_is_good_no_more_runs_no_script_and_starts_no_server() {
    let evicted = async |world: &World, _: &Value| {
        let gone = Shutdown::Evict(vec![item_id(SECRET)]);
        world.mcp.shutdown(&gone).await;
    };
    refuses(evicted, "SecretRevoked").await;
    let expired = async |_: &World, _: &Value| set_exec_now(EXPIRES + 1);
    refuses(expired, "SecretExpired").await;
    // The call itself expires later. After its scripts the secret is opened first, and says so.
    let late = async |_: &World, _: &Value| set_exec_now(EXPIRES + 100);
    for at in [At::Queued, At::LooksUp] {
        let ended = (Some("BrokerRequestExpired".into()), false, false);
        assert_eq!(start(at, late).await, ended, "{at:?}");
    }
    set_exec_now(NOW);
}

/// The kill switch ends a request that waits in the queue. Its turn comes, and nothing of it runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_was_stopped_in_the_queue_runs_nothing() {
    let mut world = World::new();
    let package = NpmFixture::new(&world);
    let (ours, other) = (
        list_body(CONNECTION, package.server(true)),
        list_body(OTHER, package.server(false)),
    );
    for body in [&ours, &other] {
        world.approve_sent("mcp.list", body).await;
    }
    std::fs::remove_file(&package.log).unwrap();
    let paused = pausing(&world, "npm", "ci*--ignore-scripts*");
    let ctx = |cancel| Ctx {
        scope: &world.scope,
        cancel,
    };
    let (source, cancel) = Cancel::pair();
    let (first, second) = (ctx(Cancel::never()), ctx(cancel));
    let ours = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        world.mcp.handle(&second, "mcp.list", obj(ours)).await
    };
    let stop = paused.during(async {
        tokio::time::sleep(Duration::from_millis(600)).await;
        source.cancel();
    });
    let (other, ours, ()) =
        tokio::join!(world.mcp.handle(&first, "mcp.list", obj(other)), ours, stop);
    for server in world.mcp.servers() {
        world.cleanup.session(server.pid());
    }
    other.unwrap();
    assert_eq!(ours.unwrap_err().cause.as_deref(), Some("cancelled"));
    let ran = package.calls();
    let looked_up = ran.iter().filter(|call| call.starts_with("install"));
    assert_eq!(looked_up.count(), 1, "{ran:?}");
}

/// `uv` runs the code of a package in up to three commands, and any of them can take minutes.
#[tokio::test(flavor = "multi_thread")]
async fn each_step_of_a_python_build_is_admitted_by_itself() {
    let steps = ["pip compile", "venv venv", "pip install"];
    for (at, waits) in ["pip?compile*", "venv*", "pip?install*"].iter().enumerate() {
        let mut world = World::new();
        let sent = list_body(CONNECTION, building(&world, ":", ":"));
        world.approve_sent("mcp.list", &sent).await;
        let log = marks(&world).join("uv.log");
        std::fs::remove_file(&log).unwrap();
        let paused = pausing(&world, "uv", waits);
        let ctx = Ctx {
            scope: &world.scope,
            cancel: Cancel::never(),
        };
        let takes_back = async {
            let connection = CONNECTION.parse().unwrap();
            assert!(local::remove_pins(&world.scope.dirs.enrolment, connection).unwrap());
        };
        let list = world.mcp.handle(&ctx, "mcp.list", obj(sent));
        let (ended, ()) = tokio::join!(list, paused.during(takes_back));
        assert_eq!(
            ended.unwrap_err().cause.as_deref(),
            Some("not_approved_here")
        );
        let ran = std::fs::read_to_string(&log).unwrap();
        let did = |(line, step): (&str, &&str)| line.starts_with(step);
        assert_eq!(ran.lines().count(), at + 1, "{ran}");
        assert!(ran.lines().zip(&steps).all(did), "{ran}");
        assert!(world.mcp.servers().is_empty());
    }
}
