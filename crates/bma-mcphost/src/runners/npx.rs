//! The `npx` runner: an npm package at an exact version with the registry's sha512 integrity,
//! run by `node` (never by `npx`, which would resolve a version of its own).
//!
//! - resolve: `npm pack <name>@<version> --ignore-scripts` into scratch; the tarball's sha512 is
//!   computed here and its `package.json` read here, as data.
//! - install: a lock is generated with `npm install --package-lock-only --ignore-scripts`, its
//!   root entry must carry the pin's version and integrity, then `npm ci --ignore-scripts` (the
//!   flag dropped only when the pin allows install scripts) checks every tarball against it. The
//!   lock is made at install time, on this machine: transitive versions are the registry's
//!   answer at that moment, each one checked against its own lock integrity.

use std::path::Path;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_broker::Refusal;
use bma_types::Code;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};

use super::tarball::{self, Manifest};
use super::{Ctx, Launch, Resolved, discard, failed, finish, os_args, prepare_dir, read_capped};
use crate::command::{fresh_dir, run};
use crate::pin::{Pin, Runner, package_version, unpinned};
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
            ctx.spawner,
            npm,
            os_args([
                "pack".into(),
                format!("{name}@{version}"),
                "--pack-destination".into(),
                dir.to_string_lossy().into_owned(),
                "--ignore-scripts".into(),
                "--json".into(),
            ]),
            base(ctx.config, &dir)?,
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
        Ok(Resolved {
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
pub async fn install(ctx: &Ctx<'_>, pin: &Pin) -> Result<std::path::PathBuf, Refusal> {
    let dir = ctx.install_dir(pin);
    let Some(work) = prepare_dir(ctx, pin)? else {
        return Ok(dir);
    };
    let result = async {
        let npm = ctx.tool("npm")?;
        let home = dir.join(".home");
        crate::command::private_dir(&home)?;
        let manifest = json!({
            "name": "bma-mcp-server",
            "private": true,
            "dependencies": { pin.package.as_str(): pin.version.as_str() },
        });
        let bytes = serde_json::to_vec(&manifest).map_err(|_| failed("npm_lock"))?;
        std::fs::write(dir.join("package.json"), bytes).map_err(|_| Code::HelperPathRefused)?;
        let env = || base(ctx.config, &home);
        let common = ["--ignore-scripts", "--no-audit", "--no-fund"];
        let mut lock_args = vec!["install", "--package-lock-only"];
        lock_args.extend(common);
        let ran = run(
            ctx.spawner,
            npm.clone(),
            os_args(lock_args),
            env()?,
            work.clone(),
            COMMAND_TIMEOUT,
        )
        .await?;
        if !ran.ok() {
            return Err(failed("npm_lock"));
        }
        check_lock(&dir, pin)?;
        let mut ci_args = vec!["ci"];
        ci_args.extend(
            common
                .iter()
                .filter(|flag| !(pin.install_scripts && **flag == "--ignore-scripts")),
        );
        let ran = run(
            ctx.spawner,
            npm,
            os_args(ci_args),
            env()?,
            work.clone(),
            COMMAND_TIMEOUT,
        )
        .await?;
        if !ran.ok() {
            return Err(failed("npm_ci"));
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
        finish(&dir)
    }
    .await;
    if result.is_err() {
        discard(&dir);
    }
    result.map(|()| dir)
}

fn check_lock(dir: &Path, pin: &Pin) -> Result<(), Refusal> {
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
    let path = dir
        .join("node_modules")
        .join(&pin.package)
        .join("package.json");
    tarball::parse(&read_capped(&path, 1024 * 1024)?)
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
    let package_dir = std::fs::canonicalize(dir.join("node_modules").join(&pin.package))
        .map_err(|_| failed("package"))?;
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
