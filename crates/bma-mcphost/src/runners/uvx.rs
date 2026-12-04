//! The `uvx` runner: a Python distribution at `name==version` with a sha256, in a `uv`
//! environment of its own.
//!
//! - resolve: `uv pip compile --generate-hashes --no-build` of `name==version`; the hashes `uv`
//!   lists for that version are the integrities a pin may name (one per published file), and the
//!   digest of the whole compiled lock ([`crate::lock`]) is answered. Nothing is built: building
//!   an sdist to read its metadata runs its build backend, package code.
//! - install: the same compile (`--no-build` unless the pin allows install scripts), whose digest
//!   must be the one approved at the machine, the top package's hashes narrowed to the pinned
//!   one (any other file of that version is then refused), `uv venv`, then `uv pip install
//!   --require-hashes` with `--only-binary :all:` unless the pin allows install scripts.
//!
//! Every `uv` invocation carries `--no-config`: no `uv.toml` or `pyproject.toml` of a parent
//! directory or of the user steers the index or the build.
//! - launch: `<venv>/bin/<name>`, the console script named like the package, as `uvx` does.

use std::path::{Path, PathBuf};

use bma_broker::Refusal;
use bma_proc::probe;

use super::npx::COMMAND_TIMEOUT;
use super::{
    Ctx, Launch, Resolved, check_lock, discard, failed, finish, os_args, prepare_dir, read_capped,
};
use crate::command::{fresh_dir, run};
use crate::local::LockRule;
use crate::pin::{Pin, Runner, package_version, unpinned};
use crate::secret_env::base;

const LOCK_MAX: u64 = 16 * 1024 * 1024;

fn normalize(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}

/// True when a lock line's head (`name==version`) is `name` at `version`, names compared
/// normalized (PEP 503).
fn is_entry(head: &str, name: &str, version: &str) -> bool {
    head.split_once("==")
        .is_some_and(|(n, v)| normalize(n) == normalize(name) && v == version)
}

/// The `sha256:<hex>` hashes `lock` lists for `name==version`.
#[must_use]
pub fn hashes_of(lock: &str, name: &str, version: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut inside = false;
    for line in lock.lines() {
        let trimmed = line.trim().trim_end_matches('\\').trim();
        if !line.starts_with([' ', '\t']) {
            inside = is_entry(
                trimmed.split_whitespace().next().unwrap_or(""),
                name,
                version,
            );
        }
        if inside {
            for word in trimmed.split_whitespace() {
                if let Some(hex) = word.strip_prefix("--hash=sha256:") {
                    let ok = hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit());
                    if ok {
                        found.push(format!("sha256:{}", hex.to_ascii_lowercase()));
                    }
                }
            }
        }
    }
    found
}

/// `lock` with the hashes of `name==version` cut to `keep`.
#[must_use]
pub fn narrowed(lock: &str, name: &str, version: &str, keep: &str) -> String {
    let keep = format!("--hash={keep}");
    let mut out = String::new();
    let mut inside = false;
    for line in lock.lines() {
        if !line.starts_with([' ', '\t']) {
            let head = line.split_whitespace().next().unwrap_or("");
            inside = is_entry(head, name, version);
            if inside {
                out.push_str(&format!("{head} {keep}\n"));
                continue;
            }
        }
        if inside {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

async fn compile(
    ctx: &Ctx<'_>,
    work: &bma_proc::WorkDir,
    name: &str,
    version: &str,
    build: bool,
) -> Result<String, Refusal> {
    let dir = work.path();
    std::fs::write(dir.join("requirements.in"), format!("{name}=={version}\n"))
        .map_err(|_| failed("uv_compile"))?;
    let mut args = os_args([
        "pip",
        "compile",
        "requirements.in",
        "--generate-hashes",
        "--no-header",
        "--quiet",
        "--no-config",
        "--output-file",
        "requirements.txt",
    ]);
    if !build {
        args.push("--no-build".into());
    }
    let ran = run(
        &ctx.how(),
        ctx.tool("uv")?,
        args,
        base(ctx.config, dir)?,
        work.clone(),
        COMMAND_TIMEOUT,
    )
    .await?;
    if !ran.ok() {
        return Err(failed("uv_compile"));
    }
    String::from_utf8(read_capped(&dir.join("requirements.txt"), LOCK_MAX)?)
        .map_err(|_| failed("uv_compile"))
}

/// Compiles `name==version` and answers its hashes.
///
/// # Errors
///
/// `X_HELPER_MCP_UNPINNED` for a range or a name that is not plain, or a version with no hash;
/// `X_HELPER_UNSUPPORTED` when `uv` is missing or fails.
pub async fn resolve(ctx: &Ctx<'_>, package: &str, version: &str) -> Result<Resolved, Refusal> {
    let (name, version) = package_version(Runner::Uvx, package, version)?;
    let work = fresh_dir(ctx.scratch, "resolve")?;
    let result = async {
        let lock = compile(ctx, &work, &name, &version, false).await?;
        let mut integrities = hashes_of(&lock, &name, &version);
        integrities.sort();
        integrities.dedup();
        let first = integrities
            .first()
            .cloned()
            .ok_or_else(|| unpinned("integrity"))?;
        ctx.ledger
            .observe(Runner::Uvx, &name, &version, &integrities)?;
        Ok(Resolved {
            lock: crate::lock::uv(&lock).ok_or_else(|| unpinned("lock_source"))?,
            bins: vec![name.clone()],
            name,
            version,
            integrity: first,
            integrities,
        })
    }
    .await;
    discard(work.path());
    result
}

/// Installs `pin` into a virtual environment of its own.
///
/// # Errors
///
/// `X_HELPER_MCP_UNPINNED` with cause `integrity_changed` when the pinned hash is not one the
/// index lists for the version; `X_HELPER_UNSUPPORTED` when a command fails.
pub async fn install(ctx: &Ctx<'_>, pin: &Pin, rule: &LockRule) -> Result<PathBuf, Refusal> {
    let dir = ctx.install_dir(pin);
    let Some(work) = prepare_dir(ctx, pin, rule)? else {
        return Ok(dir);
    };
    let result = async {
        let lock = compile(ctx, &work, &pin.package, &pin.version, pin.install_scripts).await?;
        let digest = crate::lock::uv(&lock).ok_or_else(|| unpinned("lock_source"))?;
        check_lock(rule, &digest)?;
        let integrity = pin.integrity.text();
        if !hashes_of(&lock, &pin.package, &pin.version).contains(&integrity) {
            return Err(unpinned("integrity_changed"));
        }
        let narrowed = narrowed(&lock, &pin.package, &pin.version, &integrity);
        std::fs::write(dir.join("requirements.lock"), narrowed).map_err(|_| failed("uv_lock"))?;
        let uv = ctx.tool("uv")?;
        let env = || base(ctx.config, &dir);
        let ran = run(
            &ctx.how(),
            uv.clone(),
            os_args(["venv", "venv", "--no-config"]),
            env()?,
            work.clone(),
            COMMAND_TIMEOUT,
        )
        .await?;
        if !ran.ok() {
            return Err(failed("uv_venv"));
        }
        let python = dir.join("venv").join("bin").join("python");
        let mut args = os_args(["pip", "install", "--python"]);
        args.push(python.into_os_string());
        args.extend(os_args([
            "--require-hashes",
            "--no-config",
            "-r",
            "requirements.lock",
        ]));
        if !pin.install_scripts {
            args.extend(os_args(["--only-binary", ":all:"]));
        }
        let ran = run(&ctx.how(), uv, args, env()?, work.clone(), COMMAND_TIMEOUT).await?;
        if !ran.ok() {
            return Err(failed("uv_install"));
        }
        finish(&dir, &digest)
    }
    .await;
    if result.is_err() {
        discard(&dir);
    }
    result.map(|()| dir)
}

/// `<venv>/bin/<name> <args>`.
///
/// # Errors
///
/// `X_HELPER_UNSUPPORTED` when the environment has no such command.
pub fn launch(pin: &Pin, dir: &Path) -> Result<Launch, Refusal> {
    let script = dir.join("venv").join("bin").join(&pin.package);
    let program = probe::at(&script).map_err(|_| failed("bin"))?;
    let venv = std::fs::canonicalize(dir.join("venv")).map_err(|_| failed("bin"))?;
    if !program.path().starts_with(&venv) {
        return Err(failed("bin"));
    }
    Ok(Launch {
        program,
        args: os_args(pin.args.iter().map(String::as_str)),
        container: None,
    })
}
