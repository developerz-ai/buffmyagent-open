//! What a gate rule may read about a call on a helper (`105/05` step 3), built from what the
//! executor is about to send.
//!
//! | Fact | Source on a helper |
//! |---|---|
//! | kind | the connection's kind: `http`, `sql`, `mcp` (`mcp_http`) |
//! | effect | the method, the SQL class; every `mcp` call writes |
//! | method, host, path | the canonical request (also the transport of `mcp`) |
//! | SQL class | the executor's own classifier |
//! | MCP tool | `params.name` of a `tools/call` body the executor will send; else none |
//! | sealed tags | the sealed item |
//! | token kind, project, agent, taint | relayed in `ExecRequest`: may only add a match |
//!
//! Not visible to a helper, so a rule that matches only on them cannot match here: the
//! connection's relayed `tags` and `environment` (the built-in rules `payment.tagged` and
//! `deploy.generic-path` therefore match only through their sealed-tag twins), header names, and
//! the SQL statement kind and objects. They become visible when `ExecRequest` relays them (plan
//! 104's message, a follow-up). An unseen fact is never counted as matched: that would gate
//! every call. An SQL statement counts as unbounded.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_approval::Facts;
use bma_approval::facts::{ConnectionFacts, HttpFacts, SqlFacts};
use bma_approval::proof::host_of;
use bma_exec::GateInput;
use bma_exec::message::{Kind, TokenKind};
use serde_json::Value;

/// The largest MCP body read for its tool name.
const MAX_MCP_BODY: usize = 1024 * 1024;

pub(crate) fn token_kind(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Client => "client",
        TokenKind::Api => "api",
        TokenKind::Agent => "agent",
    }
}

/// `params.name` of a `tools/call` in the base64url body of an `mcp_http` request.
fn mcp_tool(request: &Value) -> Option<String> {
    let text = request.get("body_b64")?.as_str()?;
    if text.len() > MAX_MCP_BODY.div_ceil(3) * 4 {
        return None;
    }
    let body: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(text).ok()?).ok()?;
    (body.get("method")?.as_str()? == "tools/call")
        .then(|| body.get("params")?.get("name")?.as_str().map(str::to_owned))
        .flatten()
}

/// What a rule may read about the call in `input`, at `now`.
#[must_use]
pub fn facts_of(input: &GateInput<'_>, now: u64) -> Facts {
    let canonical = input.canonical;
    let request = input.request;
    let class = input.sql_class.unwrap_or("unknown");
    let (kind, effect) = match request.connection.kind {
        Kind::Sql => ("sql", Facts::effect_of_sql_class(class)),
        Kind::McpHttp => ("mcp", "write"),
        _ => ("http", Facts::effect_of_method(&canonical.method)),
    };
    let http = (kind != "sql").then(|| {
        let path = canonical
            .url
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]))
            .unwrap_or("/");
        HttpFacts {
            method: canonical.method.clone(),
            host: host_of(&canonical.url)
                .unwrap_or_default()
                .to_ascii_lowercase(),
            path: path.split(['?', '#']).next().unwrap_or("/").to_owned(),
            header_names: Vec::new(),
        }
    });
    let sql = (kind == "sql").then(|| SqlFacts {
        class: class.to_owned(),
        statement: String::new(),
        objects: Vec::new(),
        unbounded: true,
    });
    Facts {
        kind: kind.to_owned(),
        effect: effect.to_owned(),
        http,
        sql,
        mcp_tool: (kind == "mcp")
            .then(|| mcp_tool(&request.request))
            .flatten(),
        secret_tags: input.tags.to_vec(),
        at: now,
        token_kind: Some(token_kind(request.actor.token_kind).to_owned()),
        connection: Some(ConnectionFacts {
            id: request.connection.id.to_string(),
            kind: kind.to_owned(),
            tags: Vec::new(),
            environment: "unknown".to_owned(),
        }),
        project: Some(request.project.id.clone()),
        agent_definition: request.actor.agent.clone(),
        tainted: request.session_tainted || request.tainted_input,
        ..Facts::default()
    }
}
