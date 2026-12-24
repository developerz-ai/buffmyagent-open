//! A server's environment: the base (`PATH`, a private `HOME`, `LANG`), the connector's
//! literals, and its secrets resolved in memory by `bma_exec::stdio_env::child_env`, which binds
//! each secret to its connector's marker host: a secret sealed for connector A is
//! `X_SECRET_BINDING_MISMATCH` for connector B.
//!
//! This is the one file of the crate that reads a secret's bytes: the value has to become the
//! child's variable. It goes nowhere else: not into an argument, a file or a log. The same values
//! become the [`Needles`] that scrub the server's output.

use std::ffi::OsString;
use std::path::Path;

use bma_broker::{Needles, Refusal, SecretBytes};
use bma_canon::SecretUse;
use bma_exec::Executor;
use bma_exec::message::{Vault, WireItem};
use bma_exec::stdio_env::{EnvVar, StdioEnv, child_env};
use bma_proc::ChildEnv;
use bma_resolve::{SealedItem, SecretControl, VaultKind};
use bma_types::{Code, ConnectionId, ItemId, OrgId};
use bma_vault::ItemAddress;

use crate::config::Config;
use crate::env::{EnvEntry, check};

/// A server's environment, ready for a spawn. `Debug` prints names only.
pub struct ServerEnv {
    /// The whole environment.
    pub env: ChildEnv,
    /// The secret values, to scrub from everything the server prints.
    pub needles: Needles,
    /// The sealed items in it: `secret.evict` of one stops the server.
    pub items: Vec<ItemId>,
    /// The connector's names, in order (the `docker` runner passes them by name).
    pub names: Vec<String>,
}

impl std::fmt::Debug for ServerEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerEnv")
            .field("names", &self.names)
            .finish_non_exhaustive()
    }
}

/// What a server's environment is built from.
pub struct EnvInput<'a> {
    /// The enrolment's org.
    pub org: OrgId,
    /// The connector.
    pub connector: ConnectionId,
    /// Its `env`.
    pub entries: &'a [EnvEntry],
    /// The sealed items the references name, as the frame carries them.
    pub items: &'a [WireItem],
}

/// The base every server and every runner command starts with.
///
/// # Errors
///
/// `X_HELPER_PATH_REFUSED` for a value with a NUL.
pub fn base(config: &Config, home: &Path) -> Result<ChildEnv, Code> {
    let mut env = ChildEnv::new()
        .base("PATH", &config.child_path)?
        .base("HOME", home)?
        .base("TMPDIR", home)?;
    if let Some(lang) = &config.lang {
        env = env.base("LANG", lang)?;
    }
    Ok(env)
}

/// Resolves the secrets of `input` in memory: the variables and the child's values and tags.
async fn resolve(
    exec: &Executor,
    input: &EnvInput<'_>,
) -> Result<(Vec<EnvVar>, bma_exec::stdio_env::ChildEnv), Refusal> {
    check(input.entries)?;
    let vars: Vec<EnvVar> = input
        .entries
        .iter()
        .filter_map(|entry| {
            Some(EnvVar {
                name: entry.name.clone(),
                reference: entry.reference.clone()?,
                item: entry.item?,
                control: SecretControl {
                    revoked: entry.revoked,
                    expires_at: entry.expires_at,
                },
            })
        })
        .collect();
    let sealed = sealed_items(input.org, input.items)?;
    let current: Vec<(ItemId, u64)> = input
        .items
        .iter()
        .map(|item| (item.item_id, item.version))
        .collect();
    let resolved = child_env(
        exec,
        &StdioEnv {
            org: input.org,
            connector: input.connector,
            vars: &vars,
            items: &sealed,
            current: &current,
        },
    )
    .await?;
    Ok((vars, resolved))
}

/// What the gate reads of the secrets of a call.
pub struct Seen {
    /// Their sealed tags.
    pub tags: Vec<String>,
    /// Each by variable, item and version, for the canonical request.
    pub uses: Vec<SecretUse>,
}

/// The tags and the versions of every secret `input` names, for the gate. The values are
/// resolved as for a start (same binding, revocation, expiry and version checks) and dropped at
/// once.
///
/// # Errors
///
/// As [`build`]: a secret that does not resolve has no tags anyone may trust.
pub async fn seen(exec: &Executor, input: &EnvInput<'_>) -> Result<Seen, Refusal> {
    let (_, resolved) = resolve(exec, input).await?;
    Ok(Seen {
        tags: resolved.tags,
        uses: resolved.uses,
    })
}

/// Builds a server's environment.
///
/// # Errors
///
/// The [`check`] of the names, the resolver's refusals, `X_SECRET_VALUE_INVALID` for a secret
/// too short to scrub, `X_HELPER_PATH_REFUSED` for a value the environment cannot hold.
pub async fn build(
    exec: &Executor,
    config: &Config,
    home: &Path,
    input: &EnvInput<'_>,
) -> Result<ServerEnv, Refusal> {
    let (vars, resolved) = resolve(exec, input).await?;
    let secrets: Vec<&SecretBytes> = resolved.vars.iter().map(|(_, value)| value).collect();
    let (needles, _) = Needles::build(&secrets, &[])?;
    let mut env = base(config, home)?;
    for entry in input.entries {
        let value = match &entry.value {
            Some(literal) => OsString::from(literal),
            None => resolved
                .vars
                .iter()
                .find(|(name, _)| *name == entry.name)
                .map(|(_, secret)| os_value(secret))
                .ok_or_else(|| Refusal::from(Code::SecretNotFound))??,
        };
        env = env.listed(&entry.name, value)?;
    }
    Ok(ServerEnv {
        env,
        needles,
        items: vars.iter().map(|var| var.item).collect(),
        names: input.entries.iter().map(|e| e.name.clone()).collect(),
    })
}

#[allow(clippy::disallowed_methods)] // The value becomes the child's variable, and only that.
fn os_value(secret: &SecretBytes) -> Result<OsString, Refusal> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(OsString::from_vec(secret.expose().to_vec()))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(secret.expose())
            .map(OsString::from)
            .map_err(|_| Refusal::from(Code::SecretFormatUnsupported))
    }
}

/// The frame's items, as the resolver reads them.
fn sealed_items(org: OrgId, items: &[WireItem]) -> Result<Vec<SealedItem>, Refusal> {
    items
        .iter()
        .map(|item| {
            let signer = item
                .signer
                .as_slice()
                .try_into()
                .map_err(|_| Refusal::from(Code::BrokerRequestInvalid).with_cause("items"))?;
            Ok(SealedItem {
                address: ItemAddress {
                    org,
                    item: item.item_id,
                    version: item.version,
                },
                vault: match item.vault {
                    Vault::Private => VaultKind::Private,
                    Vault::Managed => VaultKind::Managed,
                },
                ciphertext: item.ciphertext.clone(),
                wrap: item.wrap.clone(),
                signer,
                signature: item.signature.clone(),
            })
        })
        .collect()
}
