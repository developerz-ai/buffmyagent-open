//! What a gate rule may read about a call on a helper (`105/05` step 3), built from what the
//! executor is about to send.
//!
//! | Fact | Source on a helper |
//! |---|---|
//! | kind | the connection's kind: `http`, `sql`, `mcp` (`mcp_http`) |
//! | effect | the method (a `GET`, `HEAD` or `OPTIONS` about to send a body is a write), the SQL class; every `mcp` call writes; an `s3_presign` link is the call it allows, an overwrite a delete |
//! | method, host, path | the canonical request (also the transport of `mcp`) |
//! | SQL class | the executor's own classifier |
//! | MCP tool | `params.name` of a `tools/call` body the executor will send, for any kind (a stdio server's line too: its canonical method is `MCP`); else none. An `mcp` body the helper cannot read exactly is refused ([`crate::mcp_body`]); a rule on kind `mcp` also matches such a call relayed as `http` |
//! | sealed tags | the sealed item |
//! | token kind, project, agent, taint | relayed in `ExecRequest`: may only add a match |
//!
//! Not visible to a helper, so a rule that matches only on them cannot match here: the
//! connection's relayed `tags` and `environment` (the built-in rules `payment.tagged` and
//! `deploy.generic-path` therefore match only through their sealed-tag twins), header names, and
//! the SQL statement kind and objects. They become visible when `ExecRequest` relays them (plan
//! 104's message, a follow-up). An unseen fact is never counted as matched: that would gate
//! every call. An SQL statement counts as unbounded.

use bma_approval::Facts;
use bma_approval::facts::{ConnectionFacts, HttpFacts, SqlFacts};
use bma_approval::proof::host_of;
use bma_broker::Refusal;
use bma_exec::GateInput;
use bma_exec::message::{Kind, TokenKind};
use bma_exec::presign_message::gate_effect;

pub(crate) fn token_kind(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Client => "client",
        TokenKind::Api => "api",
        TokenKind::Agent => "agent",
    }
}

/// What a rule may read about the call in `input`, at `now`.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` for an `mcp_http` body the helper cannot read exactly
/// ([`crate::mcp_body`]): it is never run with an unknown tool.
pub fn facts_of(input: &GateInput<'_>, now: u64) -> Result<Facts, Refusal> {
    let canonical = input.canonical;
    let request = input.request;
    let class = input.sql_class.unwrap_or("unknown");
    let body = input.body.unwrap_or_default();
    let (kind, effect) = match request.connection.kind {
        Kind::Sql => ("sql", Facts::effect_of_sql_class(class)),
        Kind::McpHttp => ("mcp", "write"),
        // A link is the HTTP call it allows; an overwrite destroys the object it replaces.
        Kind::S3Presign => ("http", gate_effect(request).unwrap_or("delete")),
        _ => ("http", Facts::effect_of_http(&canonical.method, body)),
    };
    // The tool is read from the bytes about to be sent, whatever kind was relayed: a call relayed
    // as `http` with a `tools/call` body is gated on its tool too.
    // A stdio server's call (`bma-mcphost`) is canonical method `MCP`; its body is the JSON-RPC
    // message written to the server, read as an HTTP `POST` body is.
    let method = if canonical.method == "MCP" {
        "POST"
    } else {
        canonical.method.as_str()
    };
    let mcp_tool = match crate::mcp_body::tool(method, body) {
        Ok(tool) => tool,
        Err(refusal) if kind == "mcp" => return Err(refusal),
        Err(_) => None,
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
    Ok(Facts {
        kind: kind.to_owned(),
        effect: effect.to_owned(),
        http,
        sql,
        mcp_tool,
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
    })
}
