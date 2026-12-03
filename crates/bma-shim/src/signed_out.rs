//! What the shim answers with no sign-in on this machine (slice step 5) and after a second 401
//! (step 8). A desktop client cannot show a browser prompt reliably, so the person is told, in
//! tool text, to sign in from a terminal.
//!
//! Signed out, `initialize` and `ping` are answered here as a server would, and `tools/list`
//! names the six tools of the constant surface, so a client lets the person call one. The first
//! tool call is answered with the instruction and the shim exits 0.

use bma_types::Code;
use serde_json::json;

use crate::forward::Reply;
use crate::rpc::{self, Request, codes};

/// The instruction, word for word in every signed-out answer.
pub const SIGN_IN: &str = "Sign in first: run `buffmyagent mcp login` in a terminal, then restart this client's connection to BuffMyAgent.";

/// The instruction after the hub refused a refreshed token too.
pub const SIGN_IN_AGAIN: &str = "BuffMyAgent refused this machine's sign-in twice. Run `buffmyagent mcp login` in a terminal, then try again.";

/// The six tools of the agent surface. Their schemas come from the hub once signed in.
pub const SURFACE: [&str; 6] = [
    "docs",
    "list_resources",
    "describe_resource",
    "read_resource",
    "write_resource",
    "delete_resource",
];

/// Protocol revisions this shim answers `initialize` with, newest first. Others get the newest.
pub const LEGACY_VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];

/// The instruction when this machine's sign-in could not be read at all.
#[must_use]
pub fn unreadable(code: Code) -> String {
    format!(
        "This machine's BuffMyAgent sign-in could not be read ({code}). Unlock the system keystore, or run `buffmyagent mcp login` in a terminal, then restart this client's connection to BuffMyAgent."
    )
}

/// The answer to `request` with no sign-in: `text` is the instruction, `code` the refusal.
pub fn answer(request: &Request, text: &str, code: Code) -> Reply {
    let result = match request.method.as_str() {
        "initialize" => initialize(request.offered_version.as_deref(), text),
        "ping" => json!({}),
        "tools/list" => tools(text),
        "tools/call" => {
            return Reply::LineThenExit(rpc::text_result_line(&request.id, text, true));
        }
        _ => return Reply::Line(error(request, text, code)),
    };
    match rpc::raw(result.to_string()) {
        Some(result) => Reply::Line(rpc::result_line(&request.id, &result)),
        None => Reply::Line(error(request, text, code)),
    }
}

/// The answer once the hub refused the refreshed token as well.
pub fn refused_twice(request: &Request) -> Reply {
    if request.method == "tools/call" {
        Reply::Line(rpc::text_result_line(&request.id, SIGN_IN_AGAIN, true))
    } else {
        Reply::Line(error(request, SIGN_IN_AGAIN, Code::HelperSignedOut))
    }
}

fn error(request: &Request, message: &str, code: Code) -> String {
    rpc::error_line(Some(&request.id), codes::SIGNED_OUT, message, Some(code))
}

fn initialize(offered: Option<&str>, text: &str) -> serde_json::Value {
    let version = LEGACY_VERSIONS
        .iter()
        .find(|version| Some(**version) == offered)
        .unwrap_or(&LEGACY_VERSIONS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": { "name": "buffmyagent", "version": env!("CARGO_PKG_VERSION") },
        "instructions": text,
    })
}

fn tools(text: &str) -> serde_json::Value {
    let tools: Vec<_> = SURFACE
        .iter()
        .map(|name| {
            json!({
                "name": name,
                "description": text,
                "inputSchema": { "type": "object" },
            })
        })
        .collect();
    json!({ "tools": tools })
}
