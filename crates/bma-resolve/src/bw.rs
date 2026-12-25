//! Bitwarden Secrets Manager, through the `bws` CLI (1.x) with a machine account access token.
//!
//! `bw://<project>/<secret>/<field>`: `project` is the project id, `secret` the secret's name
//! (its `key`), `field` is `value` or `note`. The Password Manager CLI is not supported: it needs
//! a master password to unlock, and none is stored.
//!
//! The `bitwarden` crate (2.1.0, checked 2026-12-02) is under the Bitwarden SDK License
//! Agreement, a proprietary license `deny.toml` does not allow in this MIT workspace, so the CLI
//! runs under [`crate::subprocess`] in two calls: `bws secret list` to map names to ids (cached
//! [`NAMES_TTL_SECONDS`]), then `bws secret get <id>` for the one value. The listing carries
//! every value of the project: it is capped at [`LIST_CAP`], kept only as names and ids, and its
//! buffer is zeroed when dropped.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use bma_broker::SecretBytes;
use bma_types::Code;
use bma_vault::format::sha256_hex;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::cache::Clock;
use crate::input::Source;
use crate::reference::{BwField, Reference};
use crate::subprocess::{Call, Cli, STDOUT_CAP, after};

/// The variable `bws` reads an access token from.
pub const TOKEN_VARIABLE: &str = "BWS_ACCESS_TOKEN";
/// The `bws` major version this adapter speaks.
pub const MAJOR: u64 = 1;
/// The cap on one project's listing. Past it, the project is too large for an agent project.
pub const LIST_CAP: usize = 8 * 1024 * 1024;
/// How long a project's name-to-id map is kept, in seconds.
pub const NAMES_TTL_SECONDS: u64 = 300;
/// The most projects whose maps are kept at once.
pub const MAX_PROJECTS: usize = 64;

const EU_CONFIG: &str = "[profiles.default]\n\
    server_api = \"https://api.bitwarden.eu\"\n\
    server_identity = \"https://identity.bitwarden.eu\"\n";

/// Where the Secrets Manager lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BwRegion {
    /// `api.bitwarden.com`, `identity.bitwarden.com` (the CLI's default).
    Us,
    /// `api.bitwarden.eu`, `identity.bitwarden.eu`.
    Eu,
    /// A self-hosted server: its one host serves `/api` and `/identity`.
    SelfHosted(String),
}

/// A lowercase DNS name: labels of `[a-z0-9-]`, not starting with `-`.
fn is_host(host: &str) -> bool {
    (1..=253).contains(&host.len())
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// A UUID in its hyphenated form: what `bws` takes as a project or secret id.
fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(at, b)| match at {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

struct Names {
    listed_at: u64,
    ids: HashMap<String, Vec<String>>,
}

/// The Bitwarden source. `Debug` names the binary and region, never a name or id read.
pub struct BwSource<C> {
    cli: Cli,
    region: BwRegion,
    clock: C,
    /// Keyed by the token's SHA-256 and the project id: one account's map is never another's.
    names: Mutex<HashMap<(String, String), Names>>,
}

impl<C> fmt::Debug for BwSource<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BwSource")
            .field("cli", &self.cli)
            .field("region", &self.region)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Listed {
    id: String,
    key: String,
}

#[derive(Deserialize)]
struct Got {
    id: String,
    #[serde(default)]
    value: Zeroizing<String>,
    #[serde(default)]
    note: Zeroizing<String>,
}

/// How `bws` 1.x begins its first error when a server answered 404. The server's answer follows.
const ANSWERED_404: &str = "\n   0: Received error message from server: [404 Not Found] ";

/// Bitwarden's own error answer. A sign-in at a wrong address gets a 404 too, and another page.
#[derive(Deserialize)]
struct Refusal {
    object: String,
}

/// `X_SECRET_NOT_FOUND` when Bitwarden answered that the project or secret does not exist (or is
/// not shared with the machine account). Anything else is unavailable, so a fallback may be tried.
fn classify(stderr: &[u8]) -> Code {
    let refusal = after(stderr, ANSWERED_404).and_then(|answer| {
        serde_json::Deserializer::from_slice(answer)
            .into_iter::<Refusal>()
            .next()?
            .ok()
    });
    match refusal {
        Some(refusal) if refusal.object == "error" => Code::SecretNotFound,
        _ => Code::SecretSourceUnavailable,
    }
}

impl<C: Clock> BwSource<C> {
    /// A source on a CLI found by [`crate::subprocess::locate`] with [`MAJOR`].
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE` when the CLI is not `bws` 1.x or a self-hosted host is not
    /// a plain lowercase DNS name.
    pub fn new(cli: Cli, region: BwRegion, clock: C) -> Result<Self, Code> {
        let host_ok = match &region {
            BwRegion::SelfHosted(host) => is_host(host),
            BwRegion::Us | BwRegion::Eu => true,
        };
        if cli.major() != MAJOR || !host_ok {
            return Err(Code::SecretSourceUnavailable);
        }
        Ok(Self {
            cli,
            region,
            clock,
            names: Mutex::new(HashMap::new()),
        })
    }

    fn call<'a>(&self, args: &[&str], cap: usize, token: &'a SecretBytes, at: Instant) -> Call<'a> {
        let mut all = Vec::new();
        if let BwRegion::SelfHosted(host) = &self.region {
            all.extend(["--server-url".into(), format!("https://{host}").into()]);
        }
        all.extend(args.iter().map(Into::into));
        let mut call = Call::new(all, cap, at);
        call.token = Some((TOKEN_VARIABLE, token));
        if self.region == BwRegion::Eu {
            call.home_files
                .push((".config/bws/config", EU_CONFIG.to_owned()));
        }
        call
    }

    /// The ids named `secret` in `project`, from the cache or a fresh listing.
    fn ids(
        &self,
        project: &str,
        secret: &str,
        token: &SecretBytes,
        deadline: Instant,
    ) -> Result<Vec<String>, Code> {
        #[allow(clippy::disallowed_methods)] // Hashed, to key the cache by account.
        let key = (sha256_hex(token.expose()), project.to_owned());
        let now = self.clock.now();
        // Locked to look up and to store only, never across `bws`: one slow listing must not
        // hold up every other project's lookup.
        let cached = self
            .names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .filter(|c| now.saturating_sub(c.listed_at) < NAMES_TTL_SECONDS)
            .map(|c| c.ids.get(secret).cloned().unwrap_or_default());
        if let Some(found) = cached {
            return Ok(found);
        }
        let args = ["secret", "list", "--output", "json", "--", project];
        let out = self.cli.run(&self.call(&args, LIST_CAP, token, deadline))?;
        if !out.success {
            return Err(classify(&out.stderr));
        }
        // Only `id` and `key` are kept; values and notes are skipped in place, and `out.stdout`
        // is zeroed when it drops at the end of this function.
        let listed: Vec<Listed> =
            serde_json::from_slice(&out.stdout).map_err(|_| Code::SecretSourceUnavailable)?;
        let mut ids: HashMap<String, Vec<String>> = HashMap::new();
        for entry in listed {
            ids.entry(entry.key).or_default().push(entry.id);
        }
        let mut names = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        if names.len() >= MAX_PROJECTS {
            names.retain(|_, c| now.saturating_sub(c.listed_at) < NAMES_TTL_SECONDS);
            if names.len() >= MAX_PROJECTS {
                names.clear();
            }
        }
        let found = ids.get(secret).cloned().unwrap_or_default();
        names.insert(
            key,
            Names {
                listed_at: now,
                ids,
            },
        );
        Ok(found)
    }
}

impl<C: Clock> Source for BwSource<C> {
    fn endpoints(&self) -> Vec<(String, u16)> {
        let hosts = match &self.region {
            BwRegion::Us => vec!["api.bitwarden.com", "identity.bitwarden.com"],
            BwRegion::Eu => vec!["api.bitwarden.eu", "identity.bitwarden.eu"],
            BwRegion::SelfHosted(host) => vec![host.as_str()],
        };
        hosts.into_iter().map(|h| (h.to_owned(), 443)).collect()
    }

    fn fetch(
        &self,
        path: &str,
        token: &SecretBytes,
        deadline: Instant,
    ) -> Result<SecretBytes, Code> {
        let Reference::Bw {
            project,
            secret,
            field,
        } = format!("bw://{path}").parse::<Reference>()?
        else {
            return Err(Code::SecretReferenceInvalid);
        };
        if !is_uuid(&project) {
            return Err(Code::SecretReferenceInvalid);
        }
        let ids = self.ids(&project, &secret, token, deadline)?;
        let id = match ids.as_slice() {
            [] => return Err(Code::SecretNotFound),
            [id] if is_uuid(id) => id.as_str(),
            // Two secrets with one name: which one is read must not depend on the listing order.
            _ => return Err(Code::SecretReferenceInvalid),
        };
        let args = ["secret", "get", "--output", "json", "--", id];
        let out = self
            .cli
            .run(&self.call(&args, STDOUT_CAP, token, deadline))?;
        if !out.success {
            return Err(classify(&out.stderr));
        }
        let mut got: Got =
            serde_json::from_slice(&out.stdout).map_err(|_| Code::SecretSourceUnavailable)?;
        if got.id != id {
            return Err(Code::SecretSourceUnavailable);
        }
        // Only the field asked for leaves; the rest of the item is dropped (and zeroed) here.
        let wanted = match field {
            BwField::Value => &mut got.value,
            BwField::Note => &mut got.note,
        };
        Ok(SecretBytes::new(std::mem::take(&mut **wanted).into_bytes()))
    }
}
