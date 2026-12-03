//! The four runners, one file each, behind one dispatch. Every program a runner starts is found
//! on this machine ([`bma_proc::probe`]) in the directories the binary listed: tests put scripted
//! fakes of `npm`, `node`, `uv` and `docker` there.
//!
//! | Step | `npx` | `uvx` | `docker` | `binary` |
//! |---|---|---|---|---|
//! | resolve | `npm pack`, sha512 of the tarball, its `package.json` | `uv pip compile --generate-hashes` | `docker pull` a tag, its repo digest | sha256 of the file |
//! | install | lock, root entry checked, `npm ci --ignore-scripts` | lock narrowed to the pinned hash, `uv pip install --require-hashes --only-binary :all:` | `docker pull` by digest | the file re-hashed |
//! | launch | `node <bin> args` | `<venv>/bin/<name> args` | `docker run --rm -i --pull=never ... image@digest args` | the file, re-hashed first |

pub mod binary;
pub mod docker;
pub mod npx;
pub mod tarball;
pub mod uvx;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use bma_broker::Refusal;
use bma_proc::{Program, Spawner, probe};
use bma_types::Code;
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::ledger::Ledger;
use crate::pin::{Pin, Runner};

/// What a runner works with: the spawner, the machine's config, the enrolment's cache.
pub struct Ctx<'a> {
    /// Starts every command.
    pub spawner: &'a Spawner,
    /// The machine.
    pub config: &'a Config,
    /// `<state>/cache/mcp`: one directory per pin, by content.
    pub cache: &'a Path,
    /// `<state>/mcp/tmp`: scratch for resolves and runner homes.
    pub scratch: &'a Path,
    /// What each `(runner, package, version)` hashed to before.
    pub ledger: &'a Ledger,
    /// Where a `binary` pin may sit, as the person listed them in this enrolment's `stdio.json`.
    pub binary_dirs: &'a [PathBuf],
}

impl Ctx<'_> {
    /// A runner program, by bare name, from the listed directories.
    ///
    /// # Errors
    ///
    /// `X_HELPER_UNSUPPORTED` with cause `runner` when it is not installed here.
    pub fn tool(&self, name: &str) -> Result<Program, Refusal> {
        probe::find(name, &self.config.runner_dirs)
            .map_err(|_| Refusal::from(Code::HelperUnsupported).with_cause("runner"))
    }

    /// The cache directory of `pin`: `<runner>-<192 bits of sha256(integrity)>`.
    #[must_use]
    pub fn install_dir(&self, pin: &Pin) -> PathBuf {
        let digest = Sha256::digest(pin.integrity.text().as_bytes());
        self.cache.join(format!(
            "{}-{}",
            pin.runner.name(),
            &hex::encode(digest)[..48]
        ))
    }
}

/// What `mcp.resolve` answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The package's declared name.
    pub name: String,
    /// Its exact version (or the tag resolved, for `docker`).
    pub version: String,
    /// The integrity to pin.
    pub integrity: String,
    /// Every integrity the registry lists for this version (`uvx`: one per file).
    pub integrities: Vec<String>,
    /// The commands it declares.
    pub bins: Vec<String>,
}

/// How a server starts.
#[derive(Debug)]
pub struct Launch {
    /// What to execute.
    pub program: Program,
    /// Its arguments.
    pub args: Vec<OsString>,
    /// The container's name, for a `docker` server: removed when it stops.
    pub container: Option<String>,
}

/// Resolves `package` at `version` for `runner`. Nothing runs that the package ships.
///
/// # Errors
///
/// The runner's refusal.
pub async fn resolve(
    ctx: &Ctx<'_>,
    runner: Runner,
    package: &str,
    version: &str,
) -> Result<Resolved, Refusal> {
    match runner {
        Runner::Npx => npx::resolve(ctx, package, version).await,
        Runner::Uvx => uvx::resolve(ctx, package, version).await,
        Runner::Docker => docker::resolve(ctx, package, version).await,
        Runner::Binary => binary::resolve(ctx, package),
    }
}

/// Installs `pin` into its cache directory, once; checks it again each time.
///
/// # Errors
///
/// `X_HELPER_MCP_UNPINNED` with cause `integrity_changed` when what arrived does not hash to
/// the pin, the runner's refusal otherwise.
pub async fn install(ctx: &Ctx<'_>, pin: &Pin) -> Result<PathBuf, Refusal> {
    ctx.ledger.admit(pin)?;
    match pin.runner {
        Runner::Npx => npx::install(ctx, pin).await,
        Runner::Uvx => uvx::install(ctx, pin).await,
        Runner::Docker => docker::install(ctx, pin).await,
        Runner::Binary => binary::check(ctx, pin).map(|_| PathBuf::new()),
    }
}

/// The program and arguments of `pin`'s server. `names` are the connector's variables, `slug`
/// names the server.
///
/// # Errors
///
/// The runner's refusal; for `binary`, a file that changed since it was pinned.
pub fn launch(
    ctx: &Ctx<'_>,
    pin: &Pin,
    dir: &Path,
    names: &[String],
    slug: &str,
) -> Result<Launch, Refusal> {
    match pin.runner {
        Runner::Npx => npx::launch(ctx, pin, dir),
        Runner::Uvx => uvx::launch(pin, dir),
        Runner::Docker => docker::launch(ctx, pin, names, slug),
        Runner::Binary => binary::launch(ctx, pin),
    }
}

/// The marker a finished install leaves.
pub(crate) const INSTALLED: &str = ".installed";

/// The cache directory of `pin` when a finished install is there, else a fresh one made for it
/// (a half-finished one is removed first).
pub(crate) fn prepare_dir(ctx: &Ctx<'_>, pin: &Pin) -> Result<Option<bma_proc::WorkDir>, Refusal> {
    let dir = ctx.install_dir(pin);
    if dir.join(INSTALLED).is_file() {
        return Ok(None);
    }
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|_| Code::HelperPathRefused)?;
    }
    crate::command::private_dir(ctx.cache)?;
    let name = dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(Code::HelperPathRefused)?;
    Ok(Some(bma_proc::WorkDir::create(ctx.cache, name)?))
}

/// Leaves the marker of a finished install.
pub(crate) fn finish(dir: &Path) -> Result<(), Refusal> {
    std::fs::write(dir.join(INSTALLED), b"").map_err(|_| Code::HelperPathRefused.into())
}

/// Reads a file the runner wrote, at most `max` bytes.
pub(crate) fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, Refusal> {
    use std::io::Read;
    let file = std::fs::File::open(path)
        .map_err(|_| Refusal::from(Code::HelperUnsupported).with_cause("runner_output"))?;
    let mut out = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| Refusal::from(Code::HelperUnsupported).with_cause("runner_output"))?;
    if out.len() as u64 > max {
        return Err(Refusal::from(Code::HostResponseTooLarge).with_cause("runner_output"));
    }
    Ok(out)
}

/// Removes a scratch directory; a failure only leaves files under the state directory.
pub(crate) fn discard(dir: &Path) {
    if std::fs::remove_dir_all(dir).is_err() {
        tracing::warn!("a scratch directory of a stdio server could not be removed");
    }
}

/// The argument list as the spawner takes it.
pub(crate) fn os_args<I, S>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    args.into_iter().map(Into::into).collect()
}

/// A failed runner command.
pub(crate) fn failed(step: &'static str) -> Refusal {
    Refusal::from(Code::HelperUnsupported).with_cause(step)
}
