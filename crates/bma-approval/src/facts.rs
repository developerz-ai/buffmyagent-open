//! What a rule may read about a call, and the evaluation of a [`Match`] against it.
//!
//! Two sources (step 3 of `105/05`). The executor derives some facts itself: kind, effect,
//! method, host, path, header names, the SQL class from its own classifier, the MCP tool name and
//! the tags of the sealed item. The rest is relayed by the cloud: the connection's tags and
//! environment, the token kind, the project, extracted values, taint. A relayed fact may add a
//! match and never remove one: [`Facts::matches`] is true when the match holds on the full facts
//! or on the executor's own facts alone.

use crate::eval::holds;
use crate::matcher::Match;

/// The HTTP request about to be sent. Never a header value or a body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpFacts {
    /// Uppercase method.
    pub method: String,
    /// Lowercase host, no port.
    pub host: String,
    /// The path, no query.
    pub path: String,
    /// Header names.
    pub header_names: Vec<String>,
}

/// The SQL statement about to run, as the executor's classifier read it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SqlFacts {
    /// `read`, `write`, `destructive`, `unknown` (`104/10`).
    pub class: String,
    /// The statement kind (`SELECT`, `DROP`, …).
    pub statement: String,
    /// Objects it names.
    pub objects: Vec<String>,
    /// No `WHERE` or `LIMIT`.
    pub unbounded: bool,
}

/// The connection, as the cloud relays it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionFacts {
    /// Connection UUID.
    pub id: String,
    /// Its type.
    pub kind: String,
    /// Its tags.
    pub tags: Vec<String>,
    /// `production`, `non_production` or `unknown`.
    pub environment: String,
}

/// Values extracted from the body, as relayed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extracted {
    /// Amount in minor units.
    pub amount_minor: Option<i64>,
    /// Currency code.
    pub currency: Option<String>,
    /// Target environment named in the body.
    pub target_env: Option<String>,
    /// GraphQL operation name.
    pub graphql_operation: Option<String>,
}

/// Everything a rule may read about one call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    // The executor's own facts.
    /// `http`, `sql`, `mcp`, `builtin`.
    pub kind: String,
    /// `read`, `write`, `delete`, derived by the executor from the method or the SQL class.
    pub effect: String,
    /// Set for `http` (and the transport of `mcp`).
    pub http: Option<HttpFacts>,
    /// Set for `sql`.
    pub sql: Option<SqlFacts>,
    /// The upstream MCP tool name.
    pub mcp_tool: Option<String>,
    /// Tags of the sealed secret item.
    pub secret_tags: Vec<String>,
    /// Unix seconds, the executor's clock.
    pub at: u64,
    // Relayed by the cloud: may only add a match.
    /// `client`, `api`, `agent`.
    pub token_kind: Option<String>,
    /// The connection.
    pub connection: Option<ConnectionFacts>,
    /// Project UUID.
    pub project: Option<String>,
    /// Agent definition UUID.
    pub agent_definition: Option<String>,
    /// Values extracted from the body.
    pub extracted: Extracted,
    /// The session is tainted.
    pub tainted: bool,
}

impl Facts {
    /// The effect of an HTTP method: `GET`, `HEAD` and `OPTIONS` read, `DELETE` deletes, the rest
    /// writes.
    #[must_use]
    pub fn effect_of_method(method: &str) -> &'static str {
        match method.to_ascii_uppercase().as_str() {
            "GET" | "HEAD" | "OPTIONS" => "read",
            "DELETE" => "delete",
            _ => "write",
        }
    }

    /// The effect of an HTTP call about to send `body`: [`Self::effect_of_method`], except that a
    /// read with a body is a `write`. A body on `GET`, `HEAD` or `OPTIONS` has no defined
    /// meaning: an upstream may act on it, or read it as the start of the next request.
    #[must_use]
    pub fn effect_of_http(method: &str, body: &[u8]) -> &'static str {
        match Self::effect_of_method(method) {
            "read" if !body.is_empty() => "write",
            effect => effect,
        }
    }

    /// The effect of a SQL class: `read` reads, `destructive` and `unknown` delete, the rest
    /// writes. `unknown` counts as the worst, since an unparsed statement could be a `DROP`.
    #[must_use]
    pub fn effect_of_sql_class(class: &str) -> &'static str {
        match class {
            "read" => "read",
            "destructive" | "unknown" => "delete",
            _ => "write",
        }
    }

    /// The executor's own facts, with everything the cloud relayed cleared. The connection is
    /// kept as one with no id, type or tags and environment `unknown`, so `tagsNone` holds on it and
    /// a relayed tag or environment cannot lift such a rule.
    #[must_use]
    pub fn own_only(&self) -> Self {
        Self {
            kind: self.kind.clone(),
            effect: self.effect.clone(),
            http: self.http.clone(),
            sql: self.sql.clone(),
            mcp_tool: self.mcp_tool.clone(),
            secret_tags: self.secret_tags.clone(),
            at: self.at,
            connection: Some(ConnectionFacts {
                environment: "unknown".to_owned(),
                ..ConnectionFacts::default()
            }),
            ..Self::default()
        }
    }

    /// Does the rule's match hold? On the full facts, or on the executor's own facts alone: a
    /// relayed fact can only add a match.
    #[must_use]
    pub fn matches(&self, rule: &Match) -> bool {
        let facts = self.with_sql_floor();
        holds(rule, &facts) || holds(rule, &facts.own_only())
    }

    /// An `sql` call the classifier said nothing about, or gave a class outside `read`, `write`,
    /// `destructive`, is class `unknown`: the worst, since an unparsed statement could be a `DROP`.
    /// A missing fact never ungates a call.
    fn with_sql_floor(&self) -> Self {
        let mut facts = self.clone();
        if facts.kind == "sql" && facts.sql.is_none() {
            facts.sql = Some(SqlFacts {
                class: "unknown".to_owned(),
                unbounded: true,
                ..SqlFacts::default()
            });
        }
        // A class the language does not know (empty, misspelled) is `unknown` too.
        if let Some(sql) = facts.sql.as_mut()
            && !matches!(sql.class.as_str(), "read" | "write" | "destructive")
        {
            sql.class = "unknown".to_owned();
        }
        facts
    }
}
