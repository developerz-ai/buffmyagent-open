//! The `npx` runner: an npm package at an exact version with the registry's sha512 integrity,
//! run by `node` (never by `npx`, which would resolve a version of its own).
//!
//! - resolve: `npm pack <name>@<version>` into scratch; the tarball's sha512 is computed here and
//!   its `package.json` read here, as data; then the full lock is generated
//!   (`npm install --package-lock-only`) and its digest answered ([`crate::lock`]).
//! - install: the lock is generated again, its root entry must carry the pin's version and
//!   integrity and its digest must be the one approved at the machine (so every transitive
//!   version is the one the person saw), then `npm ci` checks every tarball against it. Scripts
//!   that may run do so under the server's rules (`crate::reach`), with this folder as their own.
//!
//! Every npm invocation carries `--ignore-scripts` (dropped only for the `ci` of a pin that
//! allows install scripts) and `--prefix <its own directory>`, so no project `.npmrc` of a parent
//! directory is read; the user and global config files are empty files in the private `HOME`,
//! and `npm_config_git` names a program that does not exist, so a git dependency fails. A lock
//! entry with no integrity or fetched from anywhere but the package's own registry over https is
//! refused before anything installs ([`crate::lock`]).

use std::path::Path;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_broker::Refusal;
use bma_types::Code;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};

use super::tarball::{self, Manifest};
use super::{
    Ctx, Installed, Launch, Prepared, Resolved, discard, failed, failed_under, finish, inside,
    os_args, prepare_dir, read_capped, scripts,
};
use crate::command::{fresh_dir, run};
use crate::local::LockRule;
use crate::pin::{Pin, Runner, package_version, unpinned};
use crate::reach::Again;
use crate::secret_env::base;

/// The longest a runner command may take.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(600);
const TARBALL_MAX: u64 = 256 * 1024 * 1024;
const LOCK_MAX: u64 = 64 * 1024 * 1024;

/// `npm pack`, then the integrity and the manifest of the tarball.
///
/// # Errors
///
/// `X_HELPER_MCP_UNPINNED` for a name or version that is not exact, or a tarball that declares
/// another name or version; `X_HELPER_UNSUPPORTED` when `npm` is missing or fails.
pub async fn resolve(ctx: &Ctx<'_>, package: &str, version: &str) -> Result<Resolved, Refusal> {
    let (name, version) = package_version(Runner::Npx, package, version)?;
    let npm = ctx.tool("npm")?;
    let work = fresh_dir(ctx.scratch, "resolve")?;
    let dir = work.path().to_path_buf();
    let result = async {
        let ran = run(
            &ctx.how(),
            npm.clone(),
            os_args([
                "pack".into(),
                format!("{name}@{version}"),
                "--pack-destination".into(),
                dir.to_string_lossy().into_owned(),
                "--ignore-scripts".into(),
                "--json".into(),
                "--prefix".into(),
                dir.to_string_lossy().into_owned(),
            ]),
            npm_env(ctx, &dir, false)?,
            work.clone(),
            COMMAND_TIMEOUT,
        )
        .await?;
        if !ran.ok() {
            return Err(failed("npm_pack"));
        }
        let tgz = read_capped(&only_tarball(&dir)?, TARBALL_MAX)?;
        let integrity = format!("sha512-{}", STANDARD.encode(Sha512::digest(&tgz)));
        let manifest = tarball::manifest(&tgz)?;
        if manifest.name != name || manifest.version != version {
            return Err(unpinned("declared"));
        }
        ctx.ledger.observe(
            Runner::Npx,
            &name,
            &version,
            std::slice::from_ref(&integrity),
        )?;
        let lock = full_lock(ctx, &npm, &work, &name, &version).await?;
        Ok(Resolved {
            lock,
            name,
            version,
            integrity: integrity.clone(),
            integrities: vec![integrity],
            bins: manifest
                .bins
                .into_iter()
                .map(|(command, _)| command)
                .collect(),
        })
    }
    .await;
    discard(&dir);
    result
}

/// The one regular `.tgz` file `npm pack` left in `dir`.
fn only_tarball(dir: &Path) -> Result<std::path::PathBuf, Refusal> {
    let entries = std::fs::read_dir(dir).map_err(|_| failed("npm_pack"))?;
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let regular = entry.file_type().is_ok_and(|kind| kind.is_file());
        if regular && entry.path().extension().is_some_and(|ext| ext == "tgz") {
            found.push(entry.path());
        }
    }
    match found.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(failed("npm_pack")),
    }
}

/// Installs `pin` into its cache directory.
///
/// # Errors
///
/// `X_HELPER_MCP_UNPINNED` with cause `integrity_changed` when the lock's root entry is not the
/// pin; `X_HELPER_UNSUPPORTED` when a command fails.
pub(crate) async fn install(
    ctx: &Ctx<'_>,
    pin: &Pin,
    rule: &LockRule,
    again: &Again<'_>,
) -> Result<Installed, Refusal> {
    let dir = ctx.install_dir(pin);
    let work = match prepare_dir(ctx, pin, rule)? {
        Prepared::Done(lock) => return Ok(Installed { dir, lock }),
        Prepared::Fresh(work) => work,
    };
    let result = async {
        let npm = ctx.tool("npm")?;
        let digest = full_lock(ctx, &npm, &work, &pin.package, &pin.version).await?;
        check_root(&dir, pin)?;
        let home = dir.join(".home");
        let mut ci_args = vec!["ci", "--no-audit", "--no-fund"];
        if !pin.install_scripts {
            ci_args.push("--ignore-scripts");
        }
        let mut args = os_args(ci_args);
        args.extend(os_args(["--prefix".into(), dir.clone().into_os_string()]));
        let sandbox = scripts(pin, again, &npm, &dir, Some(&digest)).await?;
        let ran = run(
            &ctx.how_under(sandbox.clone()),
            npm,
            args,
            npm_env(ctx, &home, pin.install_scripts)?,
            work.clone(),
            COMMAND_TIMEOUT,
        )
        .await?;
        if !ran.ok() {
            return Err(failed_under("npm_ci", &sandbox));
        }
        let installed = installed_manifest(&dir, pin)?;
        if installed.version != pin.version {
            return Err(unpinned("integrity_changed"));
        }
        ctx.ledger.observe(
            Runner::Npx,
            &pin.package,
            &pin.version,
            &[pin.integrity.text()],
        )?;
        finish(&dir, &digest)?;
        Ok(digest)
    }
    .await;
    if result.is_err() {
        discard(&dir);
    }
    result.map(|lock| Installed { dir, lock })
}

/// The environment of an npm command: the base, with empty user and global config files in the
/// private `home` and, unless `scripts`, `npm_config_ignore_scripts` too.
fn npm_env(ctx: &Ctx<'_>, home: &Path, scripts: bool) -> Result<bma_proc::ChildEnv, Refusal> {
    crate::command::private_dir(home)?;
    // Two files: npm refuses one that is named as both.
    let [user, global] = ["npmrc", "npmrc-global"].map(|name| home.join(name));
    for npmrc in [&user, &global] {
        std::fs::write(npmrc, b"").map_err(|_| Code::HelperPathRefused)?;
    }
    let mut env = base(ctx.config, home)?
        .listed("npm_config_userconfig", &user)?
        .listed("npm_config_globalconfig", &global)?
        // A git dependency fails: there is no git here.
        .listed("npm_config_git", home.join("no-git-here"))?;
    if !scripts {
        env = env.listed("npm_config_ignore_scripts", "true")?;
    }
    Ok(env)
}

/// Generates the full lock of `name@version` in `work` (scripts off) and answers its digest.
async fn full_lock(
    ctx: &Ctx<'_>,
    npm: &bma_proc::Program,
    work: &bma_proc::WorkDir,
    name: &str,
    version: &str,
) -> Result<String, Refusal> {
    let dir = work.path();
    let manifest = json!({
        "name": "bma-mcp-server",
        "private": true,
        "dependencies": { name: version },
    });
    let bytes = serde_json::to_vec(&manifest).map_err(|_| failed("npm_lock"))?;
    std::fs::write(dir.join("package.json"), bytes).map_err(|_| Code::HelperPathRefused)?;
    let mut args = os_args([
        "install",
        "--package-lock-only",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--prefix",
    ]);
    args.push(dir.as_os_str().to_owned());
    let ran = run(
        &ctx.how(),
        npm.clone(),
        args,
        npm_env(ctx, &dir.join(".home"), false)?,
        work.clone(),
        COMMAND_TIMEOUT,
    )
    .await?;
    if !ran.ok() {
        return Err(failed("npm_lock"));
    }
    let lock: Value =
        serde_json::from_slice(&read_capped(&dir.join("package-lock.json"), LOCK_MAX)?)
            .map_err(|_| failed("npm_lock"))?;
    crate::lock::npm(&lock, &format!("node_modules/{name}")).ok_or_else(|| {
        tracing::warn!("an npm lock names a source its digest cannot bind: refused");
        unpinned("lock_source")
    })
}

fn check_root(dir: &Path, pin: &Pin) -> Result<(), Refusal> {
    let lock: Value =
        serde_json::from_slice(&read_capped(&dir.join("package-lock.json"), LOCK_MAX)?)
            .map_err(|_| failed("npm_lock"))?;
    let root = lock
        .get("packages")
        .and_then(|packages| packages.get(format!("node_modules/{}", pin.package)))
        .ok_or_else(|| failed("npm_lock"))?;
    let field = |name: &str| root.get(name).and_then(Value::as_str);
    if field("version") != Some(pin.version.as_str())
        || field("integrity") != Some(pin.integrity.text().as_str())
    {
        return Err(unpinned("integrity_changed"));
    }
    Ok(())
}

fn installed_manifest(dir: &Path, pin: &Pin) -> Result<Manifest, Refusal> {
    // A script may have left a link in its place.
    let package = inside(dir, &dir.join("node_modules").join(&pin.package))?;
    tarball::parse(&read_capped(&package.join("package.json"), 1024 * 1024)?)
}

/// `node <the package's binary> <args>`. The binary path is the package's own declaration and
/// must stay inside the package after links are followed.
///
/// # Errors
///
/// `X_HELPER_UNSUPPORTED` when `node` is missing or the package declares no single binary;
/// `X_HELPER_PATH_REFUSED` for a binary outside the package.
pub fn launch(ctx: &Ctx<'_>, pin: &Pin, dir: &Path) -> Result<Launch, Refusal> {
    let node = ctx.tool("node")?;
    let package_dir = inside(dir, &dir.join("node_modules").join(&pin.package))?;
    let manifest = installed_manifest(dir, pin)?;
    let bin = manifest.main_bin().ok_or_else(|| failed("bin"))?;
    let path = std::fs::canonicalize(package_dir.join(bin)).map_err(|_| failed("bin"))?;
    if !path.starts_with(&package_dir) || !path.is_file() {
        return Err(Refusal::from(Code::HelperPathRefused).with_cause("bin"));
    }
    let mut args = os_args([path.into_os_string()]);
    args.extend(os_args(pin.args.iter().map(String::as_str)));
    Ok(Launch {
        program: node,
        args,
        container: None,
    })
}
