//! The real `npm` installs a pinned server, in the environment and with the arguments the helper
//! gives it. The stand-in of the other tests only plays the registry here: it takes whatever it is
//! given, and once hid that the real one refused every install. Nothing leaves the machine.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// As `no_scripts.rs`: bma-proc's supervision is proven on Linux only.
#![cfg(target_os = "linux")]

mod support;

use std::path::PathBuf;

use support::npm::NpmFixture;
use support::*;

/// The `node` and the `npm` of this machine: the script itself, since `env node` would find the
/// stand-in. On `PATH` may lie a link to it, or a wrapper of a version manager with `node` beside it.
fn installed() -> Option<(PathBuf, PathBuf)> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|folder| {
        let node = folder.join("node").canonicalize().ok()?;
        let beside = node
            .parent()?
            .parent()?
            .join("lib/node_modules/npm/bin/npm-cli.js");
        let found = [folder.join("npm"), beside].map(|npm| npm.canonicalize());
        let mut found = found.into_iter().flatten();
        let npm = found.find(|npm| npm.ends_with("npm-cli.js"))?;
        Some((node, npm))
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn the_real_npm_installs_a_pinned_server() {
    let Some((node, npm)) = installed() else {
        assert!(std::env::var_os("CI").is_none(), "CI has no npm");
        println!("skipped: no npm on PATH");
        return;
    };
    let mut world = World::new();
    let fixture = NpmFixture::new(&world);
    let (stand_in, registry) = (world.fakebin.join("npm"), world.fakebin.join("registry"));
    std::fs::rename(&stand_in, &registry).unwrap();
    // The tarball goes into npm's cache first, where it is found by the integrity in the lock.
    let script = format!(
        "#!/bin/sh\nreal() {{ '{}' '{}' \"$@\" --offline --no-update-notifier; }}\n\
         [ \"$1\" = ci ] || exec /bin/sh '{}' \"$@\"\n\
         real cache add '{}/pkg.tgz' && real \"$@\"\n",
        node.display(),
        npm.display(),
        registry.display(),
        fixture.fix.display()
    );
    support::fake::script(&stand_in, &script);
    let hello = call_body(CONNECTION, fixture.server(false), "hello");
    let answer = world.send("mcp.call", hello).await.unwrap();
    assert!(text_of(&answer).starts_with("hello from"));
    assert!(!fixture.marker().exists(), "the install script did not run");
}
