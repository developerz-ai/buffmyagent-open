//! The bodies of `mcp.resolve`, `mcp.list`, `mcp.call` and `mcp.stop` (owned by `105/09`).
//! Strict: every object refuses a field it does not know, and a refused body is not echoed.
//!
//! ```json
//! { "t": "mcp.call", "connection": "<uuid>",
//!   "server": { "runner": "npx", "package": "example-server", "version": "1.2.3",
//!               "integrity": "sha512-...", "args": [], "env": [{ "name": "API_TOKEN",
//!               "reference": "bma://token", "item": "<uuid>" }], "install_scripts": false },
//!   "items": [ <sealed item, as ExecRequest.items> ],
//!   "project": { "id": "<uuid>", "ref": "acme/app" }, "actor": { ... ExecRequest.actor },
//!   "tool": "search", "arguments": { "q": "x" }, "nonce": "<22 b64url>", "exp": 1900000300 }
//! ```

use bma_broker::{LimitsInput, Refusal};
use bma_exec::message::{Actor, Consent, Project, WireItem};
use bma_sandbox::Mode;
use bma_types::{Code, ConnectionId};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::env::EnvEntry;
use crate::pin::{Pin, Runner};

/// `mcp.resolve`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveBody {
    /// The runner.
    pub runner: Runner,
    /// Package, image or absolute path.
    pub package: String,
    /// Exact version (`npx`, `uvx`), tag (`docker`), or empty (`binary`).
    #[serde(default)]
    pub version: String,
    /// Who asked: the helper's owner only (`crate::owner`).
    pub actor: Actor,
}

/// A connector's server, as 103 stores it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSpec {
    /// The runner.
    pub runner: Runner,
    /// Package, image or absolute path.
    pub package: String,
    /// Exact version or label.
    #[serde(default)]
    pub version: String,
    /// The pinned integrity.
    #[serde(default)]
    pub integrity: String,
    /// The server's own arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// Its variables.
    #[serde(default)]
    pub env: Vec<EnvEntry>,
    /// Package install scripts may run.
    #[serde(default)]
    pub install_scripts: bool,
    /// How close it is to be kept (`105/12`): `fs`, `fs_nonet`; `off`, `none` or nothing for no mode.
    #[serde(default)]
    pub sandbox: Option<String>,
}

impl ServerSpec {
    /// The mode its definition asks for.
    ///
    /// # Errors
    ///
    /// `X_HELPER_SANDBOX_UNAVAILABLE`, cause `mode`, for one this helper does not know: it never
    /// starts with less than was asked for.
    pub fn mode(&self) -> Result<Mode, Refusal> {
        let name = self.sandbox.as_deref().filter(|name| *name != "off");
        name.map_or(Some(Mode::None), Mode::from_name)
            .ok_or_else(|| Refusal::from(Code::HelperSandboxUnavailable).with_cause("mode"))
    }

    /// The checked pin.
    ///
    /// # Errors
    ///
    /// The pin's refusals; as [`ServerSpec::mode`].
    pub fn pin(&self) -> Result<Pin, Refusal> {
        self.mode()?;
        Pin::parse(
            self.runner,
            &self.package,
            &self.version,
            &self.integrity,
            &self.args,
            self.install_scripts,
        )
    }
}

/// `mcp.list`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListBody {
    /// The connection.
    pub connection: ConnectionId,
    /// Its server.
    pub server: ServerSpec,
    /// The sealed items its variables name.
    #[serde(default)]
    pub items: Vec<WireItem>,
    /// Who asked: admitted as `mcp.call` is (`crate::owner`).
    pub actor: Actor,
    /// Caps and timers.
    #[serde(default)]
    pub limits: LimitsInput,
}

/// `mcp.call`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallBody {
    /// The connection.
    pub connection: ConnectionId,
    /// Its server.
    pub server: ServerSpec,
    /// The sealed items its variables name.
    #[serde(default)]
    pub items: Vec<WireItem>,
    /// The project of the call.
    pub project: Project,
    /// Who asked.
    pub actor: Actor,
    /// The tool.
    pub tool: String,
    /// Its arguments.
    #[serde(default)]
    pub arguments: Map<String, Value>,
    /// Enters the canonical request.
    pub nonce: String,
    /// Unix seconds after which the call and any approval of it are void.
    pub exp: u64,
    /// What the client relayed.
    #[serde(default)]
    pub consent: Consent,
    /// An approval proof, opaque here.
    #[serde(default)]
    pub approval: Option<Value>,
    /// Caps and timers.
    #[serde(default)]
    pub limits: LimitsInput,
}

/// `mcp.stop`: one connection's servers, or all of this enrolment's.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopBody {
    /// The connection; none stops every server.
    #[serde(default)]
    pub connection: Option<ConnectionId>,
}

/// Reads a body.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` with cause `shape` or `syntax`; nothing of the input is echoed.
pub fn parse<T: DeserializeOwned>(body: Map<String, Value>) -> Result<T, Refusal> {
    serde_json::from_value(Value::Object(body)).map_err(|error| {
        let cause = if error.is_data() { "shape" } else { "syntax" };
        Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
    })
}
