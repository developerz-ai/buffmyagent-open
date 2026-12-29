//! What a gate rule may read about a call (`105/05` step 3), built from what the executor is about
//! to send. One reading for every place a call is gated: the helper, the sidecar's signed gates
//! and the browser core.
//!
//! | Fact | Source |
//! |---|---|
//! | kind | the connection's kind: `http`, `sql`, `mcp` (`mcp_http`) |
//! | effect | the method (a `GET`, `HEAD` or `OPTIONS` about to send a body is a write), the SQL class; every `mcp` call writes; an `s3_presign` link is the call it allows, an overwrite a delete |
//! | method, host, path | the canonical request (also the transport of `mcp`) |
//! | header names | the caller's and those the secret will write, lower case. A rule compares names as the loosest server reads them (`bma_types::name_as_read`): CGI, WSGI and PHP servers take `x_http_method_override` for `x-http-method-override` |
//! | SQL class | the executor's own classifier |
//! | MCP tool | [`facts_of`]: `params.name` of a `tools/call` body about to be sent, for any kind (a stdio server's line too: its canonical method is `MCP`); else none. A body that cannot be read exactly is refused for `mcp`, and for any other kind when it may be a tool call and a rule asks for the tool ([`crate::mcp_body`]); a rule on kind `mcp` also matches such a call relayed as `http`. For a gate with a rule on a tool, a body its headers say is encoded is read decoded too ([`crate::body_encoding`]) |
//! | sealed tags | the sealed item |
//! | token kind, project, agent, taint | relayed in `ExecRequest`: may only add a match |
//!
//! `connection.kind` is the app's text. It says which path of the executor runs, and each path
//! states its own effect here; no kind is a read by itself.
//!
//! Not visible, so a rule that matches only on them cannot match: the connection's relayed
//! `tags` and `environment` (the built-in rules `payment.tagged` and `deploy.generic-path`
//! therefore match only through their sealed-tag twins), and the SQL statement kind and objects.
//! They become visible when `ExecRequest` relays them (plan 104's message, a follow-up). An
//! unseen fact is never counted as matched: that would gate every call. An SQL statement counts
//! as unbounded.

use bma_approval::facts::{ConnectionFacts, HttpFacts, SqlFacts};
use bma_approval::proof::host_of;
use bma_approval::{Facts, Gate};
use bma_broker::Refusal;
use bma_canon::CanonicalRequest;
use bma_vault::managed::SignedGates;
use serde_json::Value;

use crate::body_encoding::{BodyEncoding, one_of};
use crate::mcp_body;
use crate::message::{Consent, ExecRequest, Kind, TokenKind};
use crate::presign_message::gate_effect;

/// What the gate sees: the canonical request the executor built, the sealed tags, the relayed
/// consent, the approval proof and, for SQL, the statement class.
pub struct GateInput<'a> {
    /// The whole request, read only: its id, actor (token kind, client, run), project and
    /// connection, for a gate that binds an approval to them (`105/05`'s `CallContext`). For the
    /// `http` and `mcp_http` kinds its `request` (the kind request) has been moved out before the
    /// gate runs and reads as `null`: the gate reads the call from `canonical` and `body`.
    pub request: &'a ExecRequest,
    /// The canonical request of the call about to be sent.
    pub canonical: &'a CanonicalRequest,
    /// The sealed item's tags; empty without a secret.
    pub tags: &'a [String],
    /// What the client relayed.
    pub consent: &'a Consent,
    /// The approval proof, opaque here.
    pub approval: Option<&'a Value>,
    /// The SQL class (`read`, `write`, `ddl`, `destructive`, `admin`, `unknown`), for SQL only.
    /// For a secret under signed gates it is the class by the rules of a write connection,
    /// whatever mode the row gives (`sql/facts.rs`, `gate_class`).
    pub sql_class: Option<&'a str>,
    /// The item list hash of a bulk call (`bma_canon::list_hash`, hex), when the call is one
    /// item of one (slice 19). A proof that claims to cover a list is refused before the gate.
    pub list_hash: Option<&'a str>,
    /// The body about to be sent, decoded: the very buffer the executor sends (`http`,
    /// `mcp_http`; empty when there is none). `None` for SQL.
    pub body: Option<&'a [u8]>,
    /// The gates sealed with the call's managed secret (104/25 step 14), from the opened
    /// envelope only: nothing in the request sets or clears them. `None` without a secret, for
    /// a private item, and for a managed one sealed without them. The sidecar's gate enforces
    /// them; a helper's gate reads its own trust files instead.
    pub signed_gates: Option<&'a SignedGates>,
    /// The names of the caller's headers about to be sent, lowercase, never a value (`http`,
    /// `mcp_http`; empty for SQL). A gate reads them for what a header can change about a call:
    /// `x-http-method-override` turns a `POST` into a `DELETE` on many servers.
    pub header_names: &'a [String],
    /// How the caller's headers say `body` is written (`http`, `mcp_http`; plain for a call whose
    /// body this executor writes). All a gate learns of a header's value.
    pub encoding: BodyEncoding,
}

/// The token kind's name, as a rule and a proof read it.
#[must_use]
pub const fn token_kind(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Client => "client",
        TokenKind::Api => "api",
        TokenKind::Agent => "agent",
    }
}

/// What a rule may read about the call in `input`, at `now`, the MCP tool included.
///
/// `gate` holds the rules they are for: only one with a rule on a tool ([`Gate::reads_tools`])
/// has an encoded body decoded and read, and refuses a body for what it may be.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` for a body that cannot be read exactly, of an `mcp_http` call or,
/// under a rule on a tool, one that may be a tool call ([`crate::mcp_body`]), and for an encoding
/// that cannot ([`crate::body_encoding`]): such a rule never misses a call unseen.
pub fn facts_of(input: &GateInput<'_>, gate: &Gate, now: u64) -> Result<Facts, Refusal> {
    // The tool is read from the bytes about to be sent, whatever kind was relayed: a call relayed
    // as `http` with a `tools/call` body is gated on its tool too.
    // A stdio server's call (`bma-mcphost`) is canonical method `MCP`; its body is the JSON-RPC
    // message written to the server, read as an HTTP `POST` body is.
    let method = match input.canonical.method.as_str() {
        "MCP" => "POST",
        method => method,
    };
    let body = input.body.unwrap_or_default();
    let asks = gate.reads_tools();
    let read = |body: &[u8]| match input.request.connection.kind {
        Kind::McpHttp => mcp_body::tool(method, body),
        _ if asks => mcp_body::tool_if_any(method, body),
        // No rule asks which tool it is, so a body that does not say changes nothing.
        _ => Ok(mcp_body::tool(method, body).unwrap_or_default()),
    };
    let mut tool = read(body)?;
    if mcp_body::holds_a_message(method, body)
        && asks
        && let Some(decoded) = input.encoding.decode(body)?
    {
        tool = one_of(tool, read(&decoded)?)?;
    }
    Ok(facts_with(input, tool, now))
}

/// [`facts_of`] with the MCP tool as the caller read it: `None` for a gate that has no rule on
/// one (the sidecar's signed gates).
#[must_use]
pub fn facts_with(input: &GateInput<'_>, mcp_tool: Option<String>, now: u64) -> Facts {
    let (canonical, request) = (input.canonical, input.request);
    let class = input.sql_class.unwrap_or("unknown");
    let (kind, effect) = match request.connection.kind {
        Kind::Sql => ("sql", Facts::effect_of_sql_class(class)),
        Kind::McpHttp => ("mcp", "write"),
        // A link is the HTTP call it allows; an overwrite destroys the object it replaces.
        Kind::S3Presign => ("http", gate_effect(request).unwrap_or("delete")),
        _ => {
            let body = input.body.unwrap_or_default();
            ("http", Facts::effect_of_http(&canonical.method, body))
        }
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
            header_names: input.header_names.to_vec(),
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
    }
}
