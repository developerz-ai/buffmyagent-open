//! A package that `uv` builds: its code runs while it is installed.

use serde_json::{Value, json};

use super::npm::marks;
use super::{World, fake};

/// A `uv` whose package does `at_compile` while its dependencies are looked up and `at_install` when
/// it is installed, and the server it installs.
pub fn building(world: &World, at_compile: &str, at_install: &str) -> Value {
    let hash = "ab".repeat(32);
    let compile = format!("> requirements.txt; ( {at_compile} )\n    ;;");
    let uv = fake::UV
        .replace("> requirements.txt ;;", &compile)
        .replace("cp requirements.lock '@LOCKCOPY@'", at_install)
        .replace("@LOG@", marks(world).join("uv.log").to_str().unwrap())
        .replace("@SERVER@", world.server.to_str().unwrap())
        .replace("@HASH@", &hash)
        .replace("@OTHER@", &"cd".repeat(32));
    fake::script(&world.fakebin.join("uv"), &uv);
    json!({
        "runner": "uvx",
        "package": "example-server",
        "version": "1.0.0",
        "integrity": format!("sha256:{hash}"),
        "args": ["normal"],
        "install_scripts": true,
    })
}
