//! Match language version 1 (`106/01`), the shape a gate rule's `match` takes. Every key is
//! optional, keys are ANDed, array members are ORed, there are no regular expressions. Bounds: at
//! most 32 members per array, 256 characters per string, 4 KiB per match as JCS. An empty array
//! is refused, so a rule cannot say "any of nothing".
//!
//! The evaluation is in [`crate::facts`]; this module holds the types and their validation.

use serde::{Deserialize, Serialize};

use crate::encoding::jcs;

/// Bounds of one match.
pub const MAX_MEMBERS: usize = 32;
/// The longest string a match may hold.
pub const MAX_CHARS: usize = 256;
/// The largest match, as JCS bytes.
pub const MAX_MATCH_BYTES: usize = 4096;

type List = Option<Vec<String>>;

/// A rule's `match`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Match {
    /// `http`, `sql`, `mcp`, `builtin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: List,
    /// `read`, `write`, `delete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: List,
    /// `client`, `api`, `agent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_kind: List,
    /// The connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<ConnectionMatch>,
    /// Project UUIDs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projects: List,
    /// Agent definition UUIDs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_definitions: List,
    /// The HTTP request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpMatch>,
    /// The SQL statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql: Option<SqlMatch>,
    /// The upstream MCP tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpMatch>,
    /// Values extracted from the body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extracted: Option<ExtractedMatch>,
    /// Tags of the sealed secret item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_tags_any: List,
    /// The session's taint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tainted: Option<bool>,
    /// A weekly window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<TimeMatch>,
}

/// `connection`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ConnectionMatch {
    /// Connection UUIDs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ids: List,
    /// Connection types.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub types: List,
    /// Matches when the connection has any of these tags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags_any: List,
    /// Matches when the connection has none of these tags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags_none: List,
    /// `production`, `non_production`, `unknown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: List,
}

/// `http`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct HttpMatch {
    /// Methods, uppercase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: List,
    /// Host globs: `*` is one label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts: List,
    /// Path templates: `*` is one segment, `**` the rest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: List,
    /// Any path segment equal to one of these words, case-insensitive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_any: List,
    /// Any header name, case-insensitive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_name_any: List,
}

/// `sql`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SqlMatch {
    /// Classes from the executor's own classifier (`104/10`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classes: List,
    /// Statement kinds, case-insensitive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statements: List,
    /// Objects named, case-insensitive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objects: List,
    /// A statement with no `WHERE` or `LIMIT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unbounded: Option<bool>,
}

/// `mcp`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct McpMatch {
    /// Tool names, exact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: List,
    /// Words of the tool name (split on `_`, `-`, `.` and camelCase).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_word_any: List,
}

/// `extracted`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExtractedMatch {
    /// The amount, in minor units, at least this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_gte_minor: Option<i64>,
    /// Currencies, case-insensitive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: List,
    /// Target environments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_env_in: List,
    /// `true`: no target environment was found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_env_absent: Option<bool>,
    /// GraphQL operation names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphql_operation_any: List,
}

/// `time`: matches inside the window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeMatch {
    /// IANA time zone. The helper evaluates `UTC`; any other zone counts as inside the window,
    /// so a time-limited gate on the helper is never narrower than the person wrote.
    pub tz: String,
    /// ISO weekdays, 1 (Monday) to 7.
    pub days: Vec<u8>,
    /// `HH:MM`, inclusive.
    pub from: String,
    /// `HH:MM`, exclusive. Earlier than `from` wraps past midnight.
    pub to: String,
}

const KINDS: &[&str] = &["http", "sql", "mcp", "builtin"];
const EFFECTS: &[&str] = &["read", "write", "delete"];
const TOKEN_KINDS: &[&str] = &["client", "api", "agent"];
const ENVIRONMENTS: &[&str] = &["production", "non_production", "unknown"];

/// Why a match is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the match breaks rule `{0}`")]
pub struct Invalid(pub &'static str);

impl Match {
    /// Checks the bounds and the enumerations.
    ///
    /// # Errors
    ///
    /// The first rule the match breaks.
    pub fn validate(&self) -> Result<(), Invalid> {
        let size = jcs(self).ok_or(Invalid("json"))?.len();
        if size > MAX_MATCH_BYTES {
            return Err(Invalid("size"));
        }
        list(&self.kind, Some(KINDS))?;
        list(&self.effect, Some(EFFECTS))?;
        list(&self.token_kind, Some(TOKEN_KINDS))?;
        list(&self.projects, None)?;
        list(&self.agent_definitions, None)?;
        list(&self.secret_tags_any, None)?;
        if let Some(c) = &self.connection {
            for each in [&c.ids, &c.types, &c.tags_any, &c.tags_none] {
                list(each, None)?;
            }
            list(&c.environment, Some(ENVIRONMENTS))?;
        }
        if let Some(h) = &self.http {
            for each in [&h.methods, &h.hosts, &h.paths, &h.segment_any] {
                list(each, None)?;
            }
            list(&h.header_name_any, None)?;
        }
        if let Some(s) = &self.sql {
            for each in [&s.classes, &s.statements, &s.objects] {
                list(each, None)?;
            }
        }
        if let Some(m) = &self.mcp {
            list(&m.tools, None)?;
            list(&m.tool_word_any, None)?;
        }
        if let Some(e) = &self.extracted {
            let safe = i64::try_from(crate::gates::MAX_SAFE_INTEGER).unwrap_or(i64::MAX);
            if e.amount_gte_minor
                .is_some_and(|amount| amount.unsigned_abs() > safe.unsigned_abs())
            {
                return Err(Invalid("amount"));
            }
            for each in [&e.currency, &e.target_env_in, &e.graphql_operation_any] {
                list(each, None)?;
            }
        }
        if let Some(t) = &self.time {
            time(t)?;
        }
        Ok(())
    }
}

fn list(value: &List, allowed: Option<&[&str]>) -> Result<(), Invalid> {
    let Some(values) = value else {
        return Ok(());
    };
    if values.is_empty() {
        return Err(Invalid("empty"));
    }
    if values.len() > MAX_MEMBERS {
        return Err(Invalid("members"));
    }
    for value in values {
        if value.is_empty() || value.chars().count() > MAX_CHARS {
            return Err(Invalid("string"));
        }
        if allowed.is_some_and(|allowed| !allowed.contains(&value.as_str())) {
            return Err(Invalid("enum"));
        }
    }
    Ok(())
}

fn time(window: &TimeMatch) -> Result<(), Invalid> {
    let days_ok = !window.days.is_empty() && window.days.iter().all(|day| (1..=7).contains(day));
    if !days_ok || window.tz.is_empty() || window.tz.len() > MAX_CHARS {
        return Err(Invalid("time"));
    }
    // `from == to` would be an empty window: a rule that never gates. Refused, not guessed.
    match (minutes(&window.from), minutes(&window.to)) {
        (Some(from), Some(to)) if from != to => {}
        _ => return Err(Invalid("time")),
    }
    Ok(())
}

/// `HH:MM` as minutes after midnight.
pub(crate) fn minutes(text: &str) -> Option<u32> {
    let (hours, minutes) = text.split_once(':')?;
    let digits = |part: &str| part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_digit());
    if !digits(hours) || !digits(minutes) {
        return None;
    }
    let hours: u32 = hours.parse().ok().filter(|hours| *hours < 24)?;
    let minutes: u32 = minutes.parse().ok().filter(|minutes| *minutes < 60)?;
    Some(hours * 60 + minutes)
}
