//! 1Password, through the official `op` CLI (2.x) with a service account token.
//!
//! 1Password publishes no official Rust SDK (checked 2026-12-02: SDKs for Go, JavaScript and
//! Python; the Rust crates found are community wrappers), so the CLI runs as a subprocess under
//! [`crate::subprocess`]: `op read --no-newline op://<vault>/<item>[/<section>]/<field>`, the
//! reference rebuilt from its parsed parts as one argument. Never `--account`, never a sign-in
//! flag: `OP_SERVICE_ACCOUNT_TOKEN` in the child's environment is the only credential.
//!
//! `op` sends the token to the sign-in address written inside the token, not to a host we
//! choose, so the token is read before the child starts: a service account token is `ops_` and
//! base64url (no padding; padding is tolerated) of a JSON object whose `signInAddress` is that
//! host. 1Password documents the `ops_` prefix and the base64url encoding; the field name is
//! from third-party validators (checked 2026-12-02), not an official schema. So the parse is
//! conservative: a token that is not that shape is `X_SECRET_FORMAT_UNSUPPORTED`, and one whose
//! sign-in host is not exactly the region's host ([`OpRegion::host`], optionally written as
//! `https://<host>` with one trailing `/`) is `X_SECRET_BINDING_MISMATCH`. Either way no child
//! runs. The region's host is the one [`Source::endpoints`] names, so the adapter item's sealed
//! binding has already admitted it. A team-specific sign-in host (`<team>.1password.com`) is
//! refused until it is needed and verified.

use std::time::Instant;

use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use bma_broker::SecretBytes;
use bma_types::Code;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::input::Source;
use crate::reference::Reference;
use crate::subprocess::{Call, Cli, STDOUT_CAP, after};

/// The variable `op` reads a service account token from.
pub const TOKEN_VARIABLE: &str = "OP_SERVICE_ACCOUNT_TOKEN";
/// The `op` major version this adapter speaks.
pub const MAJOR: u64 = 2;
/// The prefix of a service account token.
pub const TOKEN_PREFIX: &str = "ops_";
/// The longest service account token read, in bytes.
const MAX_TOKEN: usize = 16 * 1024;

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

/// `X_SECRET_NOT_FOUND` when `op` says that the vault, item or field of `reference` does not exist:
/// `could not read secret '<reference>': <cause>`, judged by how the cause begins. It repeats the
/// names, which may read like any refusal, so each is matched where `op` puts it. Anything else
/// (auth, rate limit, network, an unknown message) is unavailable, so a fallback may be tried.
fn classify(stderr: &[u8], reference: &str) -> Code {
    let mut parts = reference.split('/').skip(2);
    let (vault, item) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let missing = [
        format!("\"{vault}\" isn't a vault"),
        format!("\"{item}\" isn't an item"),
        format!("item '{vault}/{item}' does not have a field"),
        "could not find item ".to_owned(),
        "could not find field ".to_owned(),
    ];
    let said = after(stderr, &format!("could not read secret '{reference}': ")).map(|cause| {
        let getting = format!("could not get item {vault}/{item}: ");
        cause.strip_prefix(getting.as_bytes()).unwrap_or(cause)
    });
    match said {
        Some(cause) if missing.iter().any(|m| cause.starts_with(m.as_bytes())) => {
            Code::SecretNotFound
        }
        _ => Code::SecretSourceUnavailable,
    }
}

/// The part of a service account token's payload that is read: only the sign-in address. The
/// other fields (keys, SRP data) are skipped by the parser, never kept.
#[derive(Deserialize)]
struct Payload {
    #[serde(rename = "signInAddress")]
    sign_in_address: String,
}

/// The sign-in host a service account token names, lowercase, without scheme or trailing `/`.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for a token that is not `ops_` and base64url JSON with a
/// string `signInAddress`.
#[allow(clippy::disallowed_methods)] // A resolver crate: reads the token's sign-in address.
pub fn sign_in_host(token: &SecretBytes) -> Result<String, Code> {
    let bytes = token.expose();
    let body = bytes
        .strip_prefix(TOKEN_PREFIX.as_bytes())
        .filter(|body| !body.is_empty() && bytes.len() <= MAX_TOKEN)
        .ok_or(Code::SecretFormatUnsupported)?;
    let engine = GeneralPurpose::new(
        &URL_SAFE,
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    let json = Zeroizing::new(
        engine
            .decode(body)
            .map_err(|_| Code::SecretFormatUnsupported)?,
    );
    let payload: Payload =
        serde_json::from_slice(&json).map_err(|_| Code::SecretFormatUnsupported)?;
    let address = payload.sign_in_address.to_ascii_lowercase();
    let host = address.strip_prefix("https://").unwrap_or(&address);
    Ok(host.strip_suffix('/').unwrap_or(host).to_owned())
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
        // `op` dials the address inside the token: it must be the host the binding admitted.
        if sign_in_host(token)? != self.region.host() {
            return Err(Code::SecretBindingMismatch);
        }
        let mut call = Call::new(
            vec!["read".into(), "--no-newline".into(), (&reference).into()],
            STDOUT_CAP,
            deadline,
        );
        call.token = Some((TOKEN_VARIABLE, token));
        let mut out = self.cli.run(&call)?;
        if !out.success {
            return Err(classify(&out.stderr, &reference));
        }
        Ok(SecretBytes::new(std::mem::take(&mut *out.stdout)))
    }
}
