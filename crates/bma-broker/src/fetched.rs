//! [`Fetched`]: a response as [`Broker::fetch`](crate::Broker::fetch) answers it. A pooled
//! response's [`Body`] holds its connection until the body is dropped.

use crate::body::Body;
use crate::taint::{Flag, TaintFacts, flags};
use crate::warning::Warning;

/// The response header an upstream MCP server names its session with. Never returned to a
/// caller; kept apart in [`Fetched::upstream_session`] for the executor's session pool.
pub const SESSION_HEADER: &str = "mcp-session-id";

/// A response. Read the body, then the flags.
pub struct Fetched {
    /// The status code.
    pub status: u16,
    /// Allowed headers, scrubbed.
    pub headers: Vec<(String, String)>,
    /// The URL of the last hop, scrubbed.
    pub final_url: String,
    /// The body, decoded, capped and scrubbed as it is read.
    pub body: Body,
    /// Dropped headers, short secrets.
    pub warnings: Vec<Warning>,
    /// The upstream's `mcp-session-id`, scrubbed: for the executor's session pool only.
    pub upstream_session: Option<String>,
    pub(crate) facts: TaintFacts,
}

impl Fetched {
    /// The taint flags, counting the body's replacements read so far.
    #[must_use]
    pub fn flags(&self) -> Vec<Flag> {
        flags(TaintFacts {
            redactions: self.facts.redactions + self.body.redactions(),
            ..self.facts
        })
    }

    /// Replacements in headers, URL and body so far.
    #[must_use]
    pub fn redactions(&self) -> u64 {
        self.facts.redactions + self.body.redactions()
    }
}
