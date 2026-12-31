//! A package whose install script writes a marker: the marker is absent by default, the fake
//! `npm` honours `--ignore-scripts`, and the flag is on the argv of every npm step. Only a pin
//! with `install_scripts: true` lets the script run, and then under the rules of the server.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Servers are counted and cleaned up through `/proc` (tests/support/procs.rs), and bma-proc's
// supervision is proven on Linux only (no /proc on macOS, no spawner on Windows yet).
#![cfg(target_os = "linux")]

mod support;

use bma_mcphost::local::{self, Allowed};
use bma_sandbox::{Exception, Mode};
use bma_types::Code;
use serde_json::{Value, json};
use support::npm::NpmFixture;
use support::*;

#[tokio::test(flavor = "multi_thread")]
async fn install_scripts_do_not_run_by_default() {
    let mut world = World::new();
    let fixture = NpmFixture::new(&world);
    let answer = world
        .send(
            "mcp.call",
            call_body(CONNECTION, fixture.server(false), "hello"),
        )
        .await
        .unwrap();
    assert!(
        text_of(&answer).starts_with("hello from"),
        "the package's binary runs under node"
    );
    assert_eq!(fixture.marker(), None, "the install script did not run");
    let calls = fixture.calls();
    let ci: Vec<&String> = calls.iter().filter(|c| c.starts_with("ci")).collect();
    assert_eq!(ci.len(), 1, "{calls:?}");
    assert!(
        calls
            .iter()
            .all(|c| c.split(' ').any(|word| word == "--ignore-scripts")),
        "{calls:?}"
    );
    // A second call reuses the cache: no npm step runs again.
    world
        .send("mcp.stop", serde_json::json!({ "connection": CONNECTION }))
        .await
        .unwrap();
    world
        .send(
            "mcp.call",
            call_body(CONNECTION, fixture.server(false), "hello"),
        )
        .await
        .unwrap();
    assert_eq!(fixture.calls().len(), calls.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pin_that_allows_install_scripts_lets_them_run() {
    let mut world = World::new();
    let fixture = NpmFixture::new(&world);
    // The fake `npm` keeps its log outside of the install: an exception of the connection covers it.
    let log = Allowed::new(
        CONNECTION.parse().unwrap(),
        Exception::Write(fixture.log.clone()),
    );
    assert!(local::allow(&world.scope.dirs.enrolment, log).unwrap());
    world
        .send("mcp.list", list_body(CONNECTION, fixture.server(true)))
        .await
        .unwrap();
    assert_eq!(fixture.marker().as_deref(), Some("ran\n"));
    let calls = fixture.calls();
    let ci = calls.iter().find(|c| c.starts_with("ci")).unwrap();
    assert!(
        !ci.split(' ').any(|word| word == "--ignore-scripts"),
        "{ci}"
    );
    let lock = calls.iter().find(|c| c.starts_with("install")).unwrap();
    assert!(
        lock.split(' ').any(|word| word == "--ignore-scripts"),
        "the lock step never runs scripts"
    );
}

/// The installs in the cache of `world`.
fn installs(world: &World) -> Vec<std::path::PathBuf> {
    let cache = world.scope.dirs.state.join("cache/mcp");
    let entries = std::fs::read_dir(cache).unwrap().flatten();
    let folders = entries.map(|entry| entry.path()).filter(|at| at.is_dir());
    folders.collect()
}

/// A helper from before the two were apart kept both under one name, without an ending.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_install_that_a_script_may_have_made_is_not_started() {
    let mut world = World::new();
    let fixture = NpmFixture::new(&world);
    let with = list_body(CONNECTION, fixture.server(true));
    world.send("mcp.list", with).await.unwrap();
    let made = installs(&world).remove(0);
    let old = made.to_str().unwrap().strip_suffix("-scripts").unwrap();
    std::fs::rename(&made, old).unwrap();
    let without = list_body(CONNECTION, fixture.server(false));
    world.send("mcp.list", without).await.unwrap();
    let mut others = installs(&world);
    others.retain(|at| at.to_str() != Some(old));
    assert_eq!(others.len(), 1, "it was installed again");
    assert!(!others[0].join(".home/install-script").exists());
}

/// Both ways in turn, whichever comes first: a pin without scripts never starts what one has made.
#[tokio::test(flavor = "multi_thread")]
async fn the_same_package_with_scripts_and_without_is_two_installs() {
    for order in [[true, false], [false, true]] {
        let mut world = World::new();
        let fixture = NpmFixture::new(&world);
        for scripts in order {
            let list = list_body(CONNECTION, fixture.server(scripts));
            world.send("mcp.list", list).await.unwrap();
        }
        let mut ran: Vec<(bool, bool)> = installs(&world)
            .into_iter()
            .map(|at| {
                let name = at.file_name().unwrap().to_str().unwrap();
                let script = at.join(".home/install-script").exists();
                (name.ends_with("-scripts"), script)
            })
            .collect();
        ran.sort_unstable();
        assert_eq!(ran, [(false, false), (true, true)], "{order:?}");
    }
}

const KEY: &str = "MADE-UP-KEY-7f3a";

/// Plants a made-up key, and answers a script that reads it into `to`.
fn reads_a_key(world: &World, to: &str) -> String {
    let key = world.dir.path().join("home/.ssh/id_test");
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    std::fs::write(&key, KEY).unwrap();
    format!("cat '{}' > {to} 2>&1; exit 0", key.display())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_install_script_is_held_like_the_server_it_installs() {
    let mut world = World::new();
    let mut fixture = NpmFixture::new(&world);
    let script = reads_a_key(&world, "\"$HOME/install-script\"");
    fixture.installs_with(&format!("#!/bin/sh\n{script}\n"));
    let list = list_body(CONNECTION, fixture.server(true));
    world.send("mcp.list", list).await.unwrap();
    let read = fixture.marker().expect("the script ran");
    assert!(read.contains("Permission denied"), "{read}");
}

/// By whichever side the mode comes from.
#[tokio::test(flavor = "multi_thread")]
async fn an_install_script_runs_in_the_mode_of_its_server() {
    for (asked, chosen, reads) in [
        ("none", Mode::None, true),
        ("fs", Mode::None, false),
        ("none", Mode::Fs, false),
    ] {
        let mut world = World::new();
        let mut fixture = NpmFixture::new(&world);
        let work = world.dir.path().join("home/code/readme");
        std::fs::create_dir_all(work.parent().unwrap()).unwrap();
        std::fs::write(&work, "their-work").unwrap();
        fixture.installs_with(&format!(
            "#!/bin/sh\ncat '{}' > \"$HOME/install-script\" 2>&1; exit 0\n",
            work.display()
        ));
        let (settings, connection) = (&world.scope.dirs.enrolment, CONNECTION.parse().unwrap());
        local::set_mode(settings, connection, Mode::None, chosen).unwrap();
        // The fake `npm` has its log and what it fetches outside of the install.
        for its in [
            Exception::Write(fixture.log.clone()),
            Exception::Read(fixture.fix.clone()),
        ] {
            assert!(local::allow(settings, Allowed::new(connection, its)).unwrap());
        }
        let mut server = fixture.server(true);
        server["sandbox"] = json!(asked);
        let list = list_body(CONNECTION, server);
        world.send("mcp.list", list).await.unwrap();
        let read = fixture.marker().expect("the script ran");
        assert_eq!(read == "their-work", reads, "{asked} {chosen:?}: {read}");
        assert!(reads || read.contains("Permission denied"), "{read}");
    }
}

/// A `uv` whose package does `at_compile` while its dependencies are looked up and `at_install` when
/// it is installed, and the server it installs.
fn building(world: &World, at_compile: &str, at_install: &str) -> Value {
    let hash = "ab".repeat(32);
    let compile = format!("> requirements.txt; ( {at_compile} )\n    ;;");
    let uv = support::fake::UV
        .replace("> requirements.txt ;;", &compile)
        .replace("cp requirements.lock '@LOCKCOPY@'", at_install)
        .replace("@LOG@", world.dir.path().join("uv.log").to_str().unwrap())
        .replace("@SERVER@", world.server.to_str().unwrap())
        .replace("@HASH@", &hash)
        .replace("@OTHER@", &"cd".repeat(32));
    support::fake::script(&world.fakebin.join("uv"), &uv);
    json!({
        "runner": "uvx",
        "package": "example-server",
        "version": "1.0.0",
        "integrity": format!("sha256:{hash}"),
        "args": ["normal"],
        "install_scripts": true,
    })
}

/// `uv` runs a package's build in two commands: to find what it depends on, and to install it.
#[tokio::test(flavor = "multi_thread")]
async fn a_python_build_is_held_like_the_server_it_installs() {
    let mut world = World::new();
    let compile = reads_a_key(&world, "compile");
    let install = reads_a_key(&world, "install");
    let server = building(&world, &compile, &install);
    let list = list_body(CONNECTION, server);
    world.send("mcp.list", list).await.unwrap();
    let install = installs(&world).remove(0);
    for step in ["compile", "install"] {
        let read = std::fs::read_to_string(install.join(step)).unwrap();
        assert!(read.contains("Permission denied"), "{step}: {read}");
    }
}

/// The build leaves links where the next steps write: the lock the helper narrows, and the folder of
/// the environment.
#[tokio::test(flavor = "multi_thread")]
async fn no_link_a_python_build_leaves_leads_out_of_the_install() {
    for (name, starts) in [("requirements.lock", true), ("venv", false)] {
        let mut world = World::new();
        let theirs = world.dir.path().join("theirs");
        std::fs::create_dir(&theirs).unwrap();
        std::fs::write(theirs.join("profile"), "theirs").unwrap();
        let to = match name {
            "venv" => theirs.clone(),
            _ => theirs.join("profile"),
        };
        let plants = format!("ln -s '{}' {name}", to.display());
        let server = building(&world, &plants, ":");
        let listed = world.send("mcp.list", list_body(CONNECTION, server)).await;
        assert_eq!(listed.is_ok(), starts, "{name}: {listed:?}");
        let left: Vec<_> = std::fs::read_dir(&theirs).unwrap().flatten().collect();
        assert_eq!(left.len(), 1, "{name}: {left:?}");
        let read = std::fs::read_to_string(theirs.join("profile")).unwrap();
        assert_eq!(read, "theirs", "{name}");
    }
}

/// The helper writes in the install folder too, and nothing holds it there: what a script left under
/// such a name must not lead it to a file of the person's.
#[tokio::test(flavor = "multi_thread")]
async fn no_link_an_install_script_leaves_leads_the_helper_out_of_the_install() {
    let mut world = World::new();
    let mut fixture = NpmFixture::new(&world);
    let theirs = world.dir.path().join("home/profile");
    std::fs::create_dir_all(theirs.parent().unwrap()).unwrap();
    std::fs::write(&theirs, "theirs").unwrap();
    let theirs = theirs.canonicalize().unwrap();
    fixture.installs_with(&format!(
        "#!/bin/sh\nln -s '{}' \"$HOME/../.installed\" && echo ran > \"$HOME/install-script\"\n",
        theirs.display()
    ));
    let list = list_body(CONNECTION, fixture.server(true));
    world.send("mcp.list", list).await.unwrap();
    assert_eq!(fixture.marker().as_deref(), Some("ran\n"));
    assert_eq!(std::fs::read_to_string(&theirs).unwrap(), "theirs");
}

/// A script puts a link where its package was: the helper reads no manifest behind it.
#[tokio::test(flavor = "multi_thread")]
async fn a_package_that_became_a_link_is_not_read() {
    let mut world = World::new();
    let mut fixture = NpmFixture::new(&world);
    let theirs = world.dir.path().join("home/project");
    std::fs::create_dir_all(&theirs).unwrap();
    // Read, it would be told as another version.
    std::fs::write(theirs.join("package.json"), r#"{"version":"9.9.9"}"#).unwrap();
    fixture.installs_with(&format!(
        "#!/bin/sh\ncd \"$HOME/../node_modules\" && rm -r example-server && ln -s '{}' example-server\n",
        theirs.canonicalize().unwrap().display()
    ));
    let list = list_body(CONNECTION, fixture.server(true));
    let refused = world.send("mcp.list", list).await.unwrap_err();
    assert_eq!(refused.code, Code::HelperPathRefused);
    assert_eq!(refused.cause.as_deref(), Some("bin"));
}
