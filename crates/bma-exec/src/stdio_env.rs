//! The environment of a stdio MCP server's child process (slice 11, step 10; used by `105/09`).
//! Stdio servers run only on a helper: each `env` reference of the connector is resolved in
//! memory by the same resolver as every other secret, and the child's environment is returned
//! as locked secrets, never written anywhere.
//!
//! A stdio secret's sealed binding is the marker host of its connector, so it can enter only
//! that connector's process. The plan writes the marker `stdio:<connector id>`; neither the
//! vault's host grammar nor `bma_broker::HostPattern` admits a `:`, so the sealed spelling is
//! [`marker`]: `stdio-<connector id>.invalid`. The `.invalid` name (RFC 2606) never resolves,
//! and an `env` injection is refused by every HTTP path anyway (`Injection::apply`).
//!
//! The marker is passed to the resolver as the connection row's only host, and the resolver
//! requires the sealed hosts to equal the row's as a set: a secret bound to connector A, or to A
//! and anything else, is `X_SECRET_BINDING_MISMATCH` for connector B. The sealed injection must
//! be `env` naming exactly the variable the connector sets.
//!
//! Each variable carries its secret's control fields (revoked, expiry) and the input the
//! versions the app holds current, exactly as an `ExecRequest` does: a revoked or expired secret,
//! or a sealed version other than the current one, never enters the child.

use std::fmt;
use std::time::Instant;

use bma_broker::{Injection, Refusal, SecretBytes};
use bma_canon::{SecretRole, SecretUse};
use bma_resolve::{ResolveInput, SealedItem, SecretControl};
use bma_types::{Code, ConnectionId, ItemId, OrgId};

use crate::executor::Executor;
use crate::secret::{SOURCE_DEADLINE, secret_ref, with_resolver};
use crate::secret_use;

/// The most variables one connector sets from secrets.
pub const MAX_VARS: usize = 64;

/// The sealed binding host of connector `id`'s stdio secrets.
#[must_use]
pub fn marker(id: ConnectionId) -> String {
    format!("stdio-{id}.invalid")
}

/// One variable the connector sets from a secret.
#[derive(Clone, Debug)]
pub struct EnvVar {
    /// `[A-Z_][A-Z0-9_]{0,63}`.
    pub name: String,
    /// `bma://`, `op://` or `bw://` text.
    pub reference: String,
    /// The sealed item behind it.
    pub item: ItemId,
    /// The secret's revoked flag and expiry, as the app holds them.
    pub control: SecretControl,
}

/// What a stdio connector's environment is built from.
pub struct StdioEnv<'a> {
    /// The org.
    pub org: OrgId,
    /// The stdio connector.
    pub connector: ConnectionId,
    /// Its variables.
    pub vars: &'a [EnvVar],
    /// The sealed items they name, one current version each, and any adapter items.
    pub items: &'a [SealedItem],
    /// The version the app holds as current for every item named, adapters included. An item
    /// with no entry, two, or another sealed version is `X_SECRET_VERSION_CONFLICT`.
    pub current: &'a [(ItemId, u64)],
}

/// The child's environment: names and locked values, and the sealed tags of the secrets behind
/// them (what a gate keyed on tags reads). `Debug` prints the names only.
pub struct ChildEnv {
    /// `(name, value)`, in the connector's order.
    pub vars: Vec<(String, SecretBytes)>,
    /// Every sealed tag of the secrets resolved, each once, in the order first seen.
    pub tags: Vec<String>,
    /// What the canonical request says of each secret: its variable, item and version.
    pub uses: Vec<SecretUse>,
}

impl fmt::Debug for ChildEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.vars.iter().map(|(name, _)| name))
            .finish()
    }
}

fn is_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Resolves every variable of `input`, on the blocking pool (a vendor source is a child process).
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` for a bad or repeated name, `X_SECRET_BINDING_MISMATCH` for a
/// secret not bound to this connector or not injected as this variable, and the resolver's
/// refusals.
pub async fn child_env(exec: &Executor, input: &StdioEnv<'_>) -> Result<ChildEnv, Refusal> {
    let invalid = |cause: &'static str| Refusal::from(Code::BrokerRequestInvalid).with_cause(cause);
    if input.vars.len() > MAX_VARS {
        return Err(invalid("env"));
    }
    let mut references = Vec::with_capacity(input.vars.len());
    for (at, var) in input.vars.iter().enumerate() {
        if !is_name(&var.name) || input.vars[..at].iter().any(|v| v.name == var.name) {
            return Err(invalid("env"));
        }
        let reference = secret_ref(&var.reference, var.item)?;
        references.push((var.name.clone(), reference, var.control));
    }
    let (org, connector) = (input.org, input.connector);
    let items = input.items.to_vec();
    let current = input.current.to_vec();
    with_resolver(exec, move |resolver, cache| {
        let row_hosts = [marker(connector)];
        let deadline = Instant::now() + SOURCE_DEADLINE;
        let mut vars = Vec::with_capacity(references.len());
        let mut tags: Vec<String> = Vec::new();
        let mut uses = Vec::with_capacity(references.len());
        for (name, reference, control) in &references {
            let input = ResolveInput {
                org,
                connection_id: connector,
                reference,
                fallback: &[],
                control: *control,
                row_hosts: &row_hosts,
                items: &items,
                current: &current,
                deadline,
            };
            let resolved = resolver.resolve(&input, cache)?;
            if resolved.inject != (Injection::Env { name: name.clone() }) {
                return Err(Code::SecretBindingMismatch.into());
            }
            for tag in &resolved.tags {
                if !tags.contains(tag) {
                    tags.push(tag.clone());
                }
            }
            uses.push(secret_use::named(SecretRole::Env(name.clone()), &resolved));
            vars.push((name.clone(), resolved.secret));
        }
        Ok(ChildEnv { vars, tags, uses })
    })
    .await
}
