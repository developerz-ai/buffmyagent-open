//! 1Password, through the official `op` CLI (2.x) with a service account token.
//!
//! 1Password publishes no official Rust SDK (checked 2026-12-02: SDKs for Go, JavaScript and
//! Python; the Rust crates found are community wrappers), so the CLI runs as a subprocess under
//! [`crate::subprocess`]: `op read --no-newline op://<vault>/<item>[/<section>]/<field>`, the
//! reference rebuilt from its parsed parts as one argument. Never `--account`, never a sign-in
//! flag: `OP_SERVICE_ACCOUNT_TOKEN` in the child's environment is the only credential.

use std::time::Instant;

use bma_broker::SecretBytes;
use bma_types::Code;

use crate::input::Source;
use crate::reference::Reference;
use crate::subprocess::{Call, Cli, STDOUT_CAP, mentions};

/// The variable `op` reads a service account token from.
pub const TOKEN_VARIABLE: &str = "OP_SERVICE_ACCOUNT_TOKEN";
/// The `op` major version this adapter speaks.
pub const MAJOR: u64 = 2;

/// The 1Password region the account lives in. The adapter token's sealed binding must admit its
/// sign-in host (the binding patterns are `*.1password.com`, `*.1password.ca`, `*.1password.eu`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OpRegion {
    /// `my.1password.com`.
    #[default]
    Com,
    /// `my.1password.ca`.
    Ca,
    /// `my.1password.eu`.
    Eu,
}

impl OpRegion {
    /// The region's sign-in host.
    #[must_use]
    pub fn host(self) -> &'static str {
        match self {
            Self::Com => "my.1password.com",
            Self::Ca => "my.1password.ca",
            Self::Eu => "my.1password.eu",
        }
    }
}

/// The 1Password source. `Debug` names the binary and region, nothing read.
#[derive(Clone, Debug)]
pub struct OpSource {
    cli: Cli,
    region: OpRegion,
}

impl OpSource {
    /// A source on a CLI found by [`crate::subprocess::locate`] with [`MAJOR`].
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE` when the CLI is not `op` 2.x.
    pub fn new(cli: Cli, region: OpRegion) -> Result<Self, Code> {
        if cli.major() != MAJOR {
            return Err(Code::SecretSourceUnavailable);
        }
        Ok(Self { cli, region })
    }
}

/// `op://…` rebuilt from the parsed parts of the sealed path.
fn op_reference(path: &str) -> Result<String, Code> {
    match format!("op://{path}").parse::<Reference>()? {
        Reference::Op {
            vault,
            item,
            section,
            field,
        } => Ok(match section {
            Some(section) => format!("op://{vault}/{item}/{section}/{field}"),
            None => format!("op://{vault}/{item}/{field}"),
        }),
        _ => Err(Code::SecretReferenceInvalid),
    }
}

/// What `op` says when the vault, item or field does not exist. Anything else (auth, rate limit,
/// network, an unknown message) is unavailable, so a fallback may be tried.
fn classify(stderr: &[u8]) -> Code {
    let missing = [
        "isn't a vault",
        "isn't an item",
        "isn't a field",
        "no item found",
        "could not find",
        "not found",
    ];
    if missing.iter().any(|needle| mentions(stderr, needle)) {
        Code::SecretNotFound
    } else {
        Code::SecretSourceUnavailable
    }
}

impl Source for OpSource {
    fn endpoints(&self) -> Vec<(String, u16)> {
        vec![(self.region.host().to_owned(), 443)]
    }

    fn fetch(
        &self,
        path: &str,
        token: &SecretBytes,
        deadline: Instant,
    ) -> Result<SecretBytes, Code> {
        let reference = op_reference(path)?;
        let mut call = Call::new(
            vec!["read".into(), "--no-newline".into(), reference.into()],
            STDOUT_CAP,
            deadline,
        );
        call.token = Some((TOKEN_VARIABLE, token));
        let mut out = self.cli.run(&call)?;
        if !out.success {
            return Err(classify(&out.stderr));
        }
        Ok(SecretBytes::new(std::mem::take(&mut *out.stdout)))
    }
}
