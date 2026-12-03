//! A real MCP client lists the six tools through the shim: the MCP Inspector's command-line mode,
//! a pinned version, launches `buffmyagent mcp` over stdio.
//!
//! Ignored by default: it needs Node (`npx`), a reachable hub in `BMA_ORIGIN`, and this machine
//! signed in to it (`buffmyagent mcp login`). Run it with
//! `BMA_ORIGIN=https://<hub> cargo test -p bma-helper --test inspector -- --ignored`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

/// The Inspector release this check is pinned to.
const INSPECTOR: &str = "@modelcontextprotocol/inspector@2.15.0";

#[test]
#[ignore = "needs npx, a reachable hub in BMA_ORIGIN and a signed-in machine"]
fn the_inspector_lists_six_tools_through_the_shim() {
    let output = std::process::Command::new("npx")
        .args([
            "-y",
            INSPECTOR,
            "--cli",
            env!("CARGO_BIN_EXE_buffmyagent"),
            "mcp",
        ])
        .args(["--method", "tools/list"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let listed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut names: Vec<&str> = listed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "delete_resource",
            "describe_resource",
            "docs",
            "list_resources",
            "read_resource",
            "write_resource"
        ]
    );
}
