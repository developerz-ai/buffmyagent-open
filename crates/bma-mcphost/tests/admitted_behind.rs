//! A call that waits behind another start of its server finds it warm. What it was admitted by holds
//! until it is written to that server, and the server is the one its settings ask for by then.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// As `runners.rs`: servers are counted and cleaned up through `/proc`.
#![cfg(target_os = "linux")]

mod support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bma_broker::Refusal;
use bma_capability::{Cancel, CancelSource, Capability, Ctx, Json};
use bma_mcphost::local;
use bma_types::{Code, ConnectionId};
use bma_vault::Injection;
use serde_json::{Value, json};
use support::kept::Person;
use support::npm::{NpmFixture, marks, pausing};
use support::*;

const SECRET: u8 = 6;

fn connection() -> ConnectionId {
    CONNECTION.parse().unwrap()
}

fn grant(world: &World, on: bool) {
    bma_egress::grants::set(&world.scope.dirs.enrolment, connection(), on).unwrap();
}

fn cause(refused: &Refusal) -> String {
    let code = format!("{:?}", refused.code);
    refused.cause.as_ref().map_or(code, ToString::to_string)
}

async fn sends(world: &World, body: Value, cancel: Cancel) -> Result<Json, Refusal> {
    let ctx = Ctx {
        scope: &world.scope,
        cancel,
    };
    let Value::Object(body) = body else {
        unreachable!()
    };
    world.mcp.handle(&ctx, "mcp.call", body).await
}

/// Everything the live server was sent.
fn seen(world: &World) -> String {
    let server = world.mcp.servers().last().cloned().unwrap();
    std::fs::read_to_string(world.workdir_of(server.pid()).join("seen.log")).unwrap()
}

/// What became of the two calls of [`behind`].
struct Ended {
    world: World,
    first: Result<Json, Refusal>,
    second: Result<Json, Refusal>,
    /// The second ended while the server still kept the first waiting.
    early: bool,
}

/// The owner calls a server, which takes a while to answer its first message. Their teammate calls it
/// too, with `edit` made to that call, and waits. Then `change` happens, and the server goes on.
async fn behind(edit: impl Fn(&mut Value), change: impl AsyncFn(&World, &CancelSource)) -> Ended {
    let mut world = World::new();
    grant(&world, true);
    let paused = pausing(&world, world.server.clone().to_str().unwrap(), "*");
    let item = item_id(SECRET);
    let mut server = world.binary("normal");
    server["env"] =
        json!([{ "name": "API_TOKEN", "reference": "bma://token", "item": item.to_string() }]);
    let name = "API_TOKEN".into();
    let marker = bma_exec::stdio_env::marker(connection());
    let secret = canary();
    let secret = sealed(item, secret.as_bytes(), &[&marker], Injection::Env { name });
    let mut first = call_body(CONNECTION, server.clone(), "hello");
    let mut second = call_body(CONNECTION, server, "hello");
    first["items"] = json!([secret]);
    second["items"] = json!([secret]);
    second["actor"] = actor(MATE);
    second["arguments"] = json!({ "q": "of the second" });
    edit(&mut second);
    world.approve_sent("mcp.call", &first).await;
    let (source, cancel) = Cancel::pair();
    let ended = AtomicBool::new(false);
    let waits = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let second = sends(&world, second, cancel).await;
        ended.store(true, Ordering::SeqCst);
        second
    };
    let meanwhile = paused.during(async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        change(&world, &source).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        ended.load(Ordering::SeqCst)
    });
    let (first, second, early) =
        tokio::join!(sends(&world, first, Cancel::never()), waits, meanwhile);
    for server in world.mcp.servers() {
        world.cleanup.session(server.pid());
    }
    Ended {
        world,
        first,
        second,
        early,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn with_nothing_changed_both_are_answered_by_one_server() {
    let ended = behind(|_| {}, async |_, _| {}).await;
    let first = text_of(&ended.first.unwrap());
    assert_eq!(first, text_of(&ended.second.unwrap()));
    assert!(seen(&ended.world).contains("of the second"));
}

/// The first is answered: the server is there, and warm. Why the second was refused.
fn not_sent(ended: Ended) -> (String, bool) {
    assert!(ended.first.is_ok(), "{:?}", ended.first);
    assert!(!seen(&ended.world).contains("of the second"));
    (cause(&ended.second.unwrap_err()), ended.early)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_is_good_no_more_is_not_written_to_the_server_it_waited_for() {
    let sooner = |second: &mut Value| second["exp"] = json!(NOW + 100);
    let ended = behind(sooner, async |world, _| world.set_now(NOW + 200)).await;
    let expired = format!("{:?}", Code::BrokerRequestExpired);
    assert_eq!(not_sent(ended), (expired, false));
    let ended = behind(|_| {}, async |world, _| grant(world, false)).await;
    assert_eq!(not_sent(ended), ("owner_pc_off".into(), false));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_waits_for_another_start_no_longer_than_it_stands() {
    let ended = behind(|_| {}, async |_, source| source.cancel()).await;
    assert_eq!(not_sent(ended), ("cancelled".into(), true));
    let hurried = |second: &mut Value| second["limits"] = json!({ "deadline_ms": 200 });
    let ended = behind(hurried, async |_, _| {}).await;
    assert_eq!(not_sent(ended), ("deadline".into(), true));
}

/// Neither is written: the server that started meanwhile is not approved any more.
#[tokio::test(flavor = "multi_thread")]
async fn a_pin_taken_back_while_its_server_starts_is_written_nothing() {
    let takes_back = async |world: &World, _: &CancelSource| {
        assert!(local::remove_pins(&world.scope.dirs.enrolment, connection()).unwrap());
    };
    let ended = behind(|_| {}, takes_back).await;
    for refused in [ended.first, ended.second] {
        assert_eq!(cause(&refused.unwrap_err()), "not_approved_here");
    }
    assert_eq!(ended.world.mcp.probe().mcp_active, 0);
}

/// The server it waited for was started before the person opened something.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_waited_gets_a_server_with_the_settings_of_now() {
    let started = std::sync::Mutex::new(None);
    let opens = async |world: &World, _: &CancelSource| {
        let pid = world.mcp.servers()[0].pid();
        *started.lock().unwrap() = procs::program_of(pid);
        let person = Person::of(world);
        std::fs::create_dir_all(&person.work).unwrap();
        person.opens();
    };
    let second = behind(|_| {}, opens).await.second;
    let before = started.lock().unwrap().unwrap();
    assert_ne!(text_of(&second.unwrap()), format!("hello from {before}"));
}

/// Nobody waits for its answer any more: its server is not started, and its approval not spent. The
/// next call finds the package installed, and waits for no failed start.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_whose_install_outlasts_its_deadline_is_not_written() {
    let mut world = World::new();
    let package = NpmFixture::new(&world);
    let mut body = call_body(CONNECTION, package.server(false), "hello");
    body["limits"] = json!({ "deadline_ms": 1500 });
    body["approval"] = json!({ "kind": "test" });
    let nonce = body["nonce"].as_str().unwrap().to_owned();
    world.approve_sent("mcp.call", &body).await;
    let paused = pausing(&world, "npm", "ci*");
    let meanwhile = paused.during(tokio::time::sleep(Duration::from_millis(1600)));
    let (ended, ()) = tokio::join!(sends(&world, body, Cancel::never()), meanwhile);
    assert_eq!(cause(&ended.unwrap_err()), "deadline");
    assert!(world.mcp.servers().is_empty());
    let approvals = &world.host.exec.parts().approvals;
    approvals.consume(org(), &nonce, NOW + 300).unwrap();
    let installs = package.calls().len();
    world.warm(&package.server(false)).await;
    assert_eq!(package.calls().len(), installs);
}

/// As above, with the time gone while the start is made ready: the secrets are opened and the rules
/// tried on threads for work that blocks, and here the only one is taken.
#[test]
fn a_start_made_ready_after_its_deadline_starts_nothing() {
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.worker_threads(2).max_blocking_threads(1);
    runtime.enable_all().build().unwrap().block_on(async {
        let mut world = World::new();
        let paused = pausing(&world, world.server.clone().to_str().unwrap(), "*");
        let server = world.binary("normal");
        let mut body = list_body(CONNECTION, server.clone());
        world.approve_sent("mcp.list", &body).await;
        body["limits"] = json!({ "deadline_ms": 400 });
        let Value::Object(body) = body else {
            unreachable!()
        };
        let ctx = Ctx {
            scope: &world.scope,
            cancel: Cancel::never(),
        };
        let (free, taken) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || taken.recv());
        let late = async {
            tokio::time::sleep(Duration::from_millis(600)).await;
            free.send(()).unwrap();
        };
        let (ended, ()) = tokio::join!(world.mcp.handle(&ctx, "mcp.list", body), late);
        assert_eq!(cause(&ended.unwrap_err()), "deadline");
        assert!(!marks(&world).join("reached").exists(), "it was started");
        // A start that failed would keep the next one waiting.
        std::fs::write(paused.go(), "").unwrap();
        world.warm(&server).await;
    });
}
