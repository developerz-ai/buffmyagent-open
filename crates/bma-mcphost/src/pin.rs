//! Pins (G9): a stdio server runs only at an exact version with its integrity.
//!
//! | Runner | Accepted pin | Refused (`X_HELPER_MCP_UNPINNED`) |
//! |---|---|---|
//! | `npx` | exact semver, `sha512-<base64>` (the registry's integrity) | ranges, tags, `latest`, git or URL specs |
//! | `uvx` | `name==version` (or the two apart), `sha256:<hex>` | unhashed, ranges |
//! | `docker` | `image@sha256:<hex>` (or the image and the digest apart) | tags |
//! | `binary` | an absolute path, `sha256:<hex>` of the file | relative paths |
//!
//! Parsing is strict and never repairs: no shell ever sees a package string, arguments are
//! arrays, and a name or version that starts with `-` or holds whitespace or a control
//! character is refused (argument injection). A refused value is never echoed.

use std::path::{Component, Path};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_broker::Refusal;
use bma_types::Code;
use serde::{Deserialize, Serialize};

pub use crate::names::{is_docker_image, is_label, is_npm_name, is_pep440, is_py_name, is_semver};

/// Which program runs a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Runner {
    /// An npm package, run by `node`.
    Npx,
    /// A Python package, in a `uv` environment.
    Uvx,
    /// A container image, by digest.
    Docker,
    /// A file on this machine.
    Binary,
}

impl Runner {
    /// The name in frames and in the cache.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Runner::Npx => "npx",
            Runner::Uvx => "uvx",
            Runner::Docker => "docker",
            Runner::Binary => "binary",
        }
    }

    /// The runner a word names (`npx`, `uvx`, `docker`, `binary`), for the local commands.
    #[must_use]
    pub fn from_name(word: &str) -> Option<Self> {
        [Runner::Npx, Runner::Uvx, Runner::Docker, Runner::Binary]
            .into_iter()
            .find(|runner| runner.name() == word)
    }
}

/// A digest algorithm of an integrity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algo {
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

/// A content digest, in one canonical spelling per runner.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Integrity {
    /// The algorithm.
    pub algo: Algo,
    /// The digest bytes.
    pub digest: Vec<u8>,
}

impl Integrity {
    /// The text a runner and a frame use: `sha512-<base64>` for npm, `sha256:<hex>` otherwise.
    #[must_use]
    pub fn text(&self) -> String {
        match self.algo {
            Algo::Sha512 => format!("sha512-{}", STANDARD.encode(&self.digest)),
            Algo::Sha256 => format!("sha256:{}", hex::encode(&self.digest)),
        }
    }

    /// The cache directory name: no separator, no padding.
    #[must_use]
    pub fn dir_name(&self) -> String {
        let algo = match self.algo {
            Algo::Sha256 => "sha256",
            Algo::Sha512 => "sha512",
        };
        format!("{algo}-{}", hex::encode(&self.digest))
    }

    /// Reads the spelling `runner` uses.
    ///
    /// # Errors
    ///
    /// `X_HELPER_MCP_UNPINNED` for any other spelling or length.
    pub fn parse(runner: Runner, text: &str) -> Result<Self, Refusal> {
        let parsed = match runner {
            Runner::Npx => text
                .strip_prefix("sha512-")
                .filter(|b64| b64.len() == 88)
                .and_then(|b64| STANDARD.decode(b64).ok())
                .filter(|digest| digest.len() == 64)
                .map(|digest| Self {
                    algo: Algo::Sha512,
                    digest,
                }),
            _ => text
                .strip_prefix("sha256:")
                .filter(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
                .filter(|hex| !hex.bytes().any(|b| b.is_ascii_uppercase()))
                .and_then(|hex| hex::decode(hex).ok())
                .map(|digest| Self {
                    algo: Algo::Sha256,
                    digest,
                }),
        };
        parsed.ok_or_else(|| unpinned("integrity"))
    }
}

/// The most arguments a pin carries, and the longest one.
pub const MAX_ARGS: usize = 64;
const MAX_ARG: usize = 4096;

/// An exact, hashed pin of one server.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Pin {
    /// The runner.
    pub runner: Runner,
    /// The package, image or absolute path, in its canonical spelling.
    pub package: String,
    /// The exact version (a label for `docker` and `binary`).
    pub version: String,
    /// What the artifact must hash to.
    pub integrity: Integrity,
    /// The server's own arguments, after everything the runner puts first.
    pub args: Vec<String>,
    /// Package install scripts may run (a person's choice in 103's UI). Default off.
    pub install_scripts: bool,
}

pub(crate) fn unpinned(cause: &'static str) -> Refusal {
    Refusal::from(Code::HelperMcpUnpinned).with_cause(cause)
}

/// `package` and `version` as a runner names them, for a pin or a resolve. `exact` is false only
/// for `docker`'s resolve, where the version is the tag to turn into a digest.
///
/// # Errors
///
/// `X_HELPER_MCP_UNPINNED` with the field that broke a rule.
pub fn package_version(
    runner: Runner,
    package: &str,
    version: &str,
) -> Result<(String, String), Refusal> {
    match runner {
        Runner::Npx => {
            if !is_npm_name(package) {
                return Err(unpinned("package"));
            }
            if !is_semver(version) {
                return Err(unpinned("version"));
            }
            Ok((package.to_owned(), version.to_owned()))
        }
        Runner::Uvx => {
            let (name, version) = match package.split_once("==") {
                Some((name, inline)) if version.is_empty() || version == inline => (name, inline),
                Some(_) => return Err(unpinned("version")),
                None => (package, version),
            };
            if !is_py_name(name) {
                return Err(unpinned("package"));
            }
            if !is_pep440(version) {
                return Err(unpinned("version"));
            }
            Ok((name.to_owned(), version.to_owned()))
        }
        Runner::Docker => {
            if !is_docker_image(package) {
                return Err(unpinned("package"));
            }
            if !is_label(version) {
                return Err(unpinned("version"));
            }
            Ok((package.to_owned(), version.to_owned()))
        }
        Runner::Binary => {
            if !is_absolute_plain(package) {
                return Err(Refusal::from(Code::HelperPathRefused).with_cause("package"));
            }
            if !version.is_empty() && !is_label(version) {
                return Err(unpinned("version"));
            }
            Ok((package.to_owned(), version.to_owned()))
        }
    }
}

/// An absolute path with no `.` or `..` component, no NUL, no control character.
#[must_use]
pub fn is_absolute_plain(path: &str) -> bool {
    let p = Path::new(path);
    p.is_absolute()
        && path.len() <= 4096
        && !path.chars().any(char::is_control)
        && !path.split('/').any(|part| part == "." || part == "..")
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

impl Pin {
    /// Checks a pin as a frame states it.
    ///
    /// # Errors
    ///
    /// `X_HELPER_MCP_UNPINNED` for a range, a tag, a git or URL spec or a missing or malformed
    /// integrity; `X_HELPER_PATH_REFUSED` for a relative `binary` path;
    /// `X_BROKER_REQUEST_INVALID` for too many or malformed arguments.
    pub fn parse(
        runner: Runner,
        package: &str,
        version: &str,
        integrity: &str,
        args: &[String],
        install_scripts: bool,
    ) -> Result<Self, Refusal> {
        let (package, integrity_text) = match (runner, package.split_once("@sha256:")) {
            (Runner::Docker, Some((image, digest))) => {
                let inline = format!("sha256:{digest}");
                if !integrity.is_empty() && integrity != inline {
                    return Err(unpinned("integrity"));
                }
                (image, inline)
            }
            _ => (package, integrity.to_owned()),
        };
        let (package, version) = package_version(runner, package, version)?;
        let integrity = Integrity::parse(runner, &integrity_text)?;
        let bad_arg = |arg: &String| arg.len() > MAX_ARG || arg.contains('\0');
        if args.len() > MAX_ARGS || args.iter().any(bad_arg) {
            return Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("args"));
        }
        Ok(Self {
            runner,
            package,
            version,
            integrity,
            args: args.to_vec(),
            install_scripts,
        })
    }
}
