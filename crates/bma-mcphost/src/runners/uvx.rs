//! The `uvx` runner: a Python distribution at `name==version` with a sha256, in a `uv`
//! environment of its own.
//!
//! - resolve: `uv pip compile --generate-hashes --no-build` of `name==version`; the hashes `uv`
//!   lists for that version are the integrities a pin may name (one per published file), and the
//!   digest of the whole compiled lock ([`crate::lock`]) is answered. The one to pin is that of a
//!   wheel that fits this machine, which `uv` names in its other format (`pylock.toml`): of any
//!   other file nothing can be installed without a build. Nothing is built here: building an sdist
//!   to read its metadata runs its build backend, package code.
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
use super::uv_lock::{hashes_of, narrowed, wheels_of};
use super::{
    Ctx, Launch, Resolved, check_lock, discard, failed, finish, os_args, prepare_dir, read_capped,
};
use crate::command::{fresh_dir, run};
use crate::local::LockRule;
use crate::pin::{Pin, Runner, package_version, unpinned};
use crate::secret_env::base;

const LOCK_MAX: u64 = 16 * 1024 * 1024;

/// The cause when the version, or one it needs, has no wheel that fits this machine. Installing it
/// means to run its build: the person has to allow install scripts for that.
pub const NO_WHEEL: &str = "no_wheel";

/// How `uv` says that. It chooses the cause and nothing else: in other words it is a failed compile.
const SAYS_NO_WHEEL: &[&str] = &[
    "has no usable wheels",
    "have no usable wheels",
    "has no wheels with a matching",
    "have no wheels with a matching",
];

/// Has `uv` write what `name==version` needs into `file`, with these flags beside the usual ones.
async fn compile_to(
    ctx: &Ctx<'_>,
    work: &bma_proc::WorkDir,
    (name, version): (&str, &str),
    file: &str,
    flags: &[&str],
) -> Result<String, Refusal> {
    let dir = work.path();
    std::fs::write(dir.join("requirements.in"), format!("{name}=={version}\n"))
        .map_err(|_| failed("uv_compile"))?;
    let mut args = os_args([
        "pip",
        "compile",
        "requirements.in",
        "--no-header",
        "--quiet",
        "--no-config",
        "--output-file",
        file,
    ]);
    args.extend(os_args(flags));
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
        let said = String::from_utf8_lossy(&ran.stderr);
        // It breaks its lines where they get long.
        let said = said.split_whitespace().collect::<Vec<_>>().join(" ");
        let no_wheel = SAYS_NO_WHEEL.iter().any(|words| said.contains(words));
        return Err(failed(if no_wheel { NO_WHEEL } else { "uv_compile" }));
    }
    String::from_utf8(read_capped(&dir.join(file), LOCK_MAX)?).map_err(|_| failed("uv_compile"))
}

/// The hashes of `name==version` and of all it needs. `build`: a package may be built for that.
async fn compile(
    ctx: &Ctx<'_>,
    work: &bma_proc::WorkDir,
    name: &str,
    version: &str,
    build: bool,
) -> Result<String, Refusal> {
    let flags = ["--generate-hashes", "--no-build"];
    let flags = if build { &flags[..1] } else { &flags[..] };
    compile_to(ctx, work, (name, version), "requirements.txt", flags).await
}

/// Compiles `name==version` and answers its hashes, a wheel that fits this machine as the one to pin.
///
/// # Errors
///
/// `X_HELPER_MCP_UNPINNED` for a range or a name that is not plain;
/// `X_HELPER_UNSUPPORTED` when `uv` is missing or fails, with cause [`NO_WHEEL`] when only a build
/// could install it, and `uv_wheel` when `uv` names no wheel it lists a hash for.
pub async fn resolve(ctx: &Ctx<'_>, package: &str, version: &str) -> Result<Resolved, Refusal> {
    let (name, version) = package_version(Runner::Uvx, package, version)?;
    let work = fresh_dir(ctx.scratch, "resolve")?;
    let result = async {
        let lock = compile(ctx, &work, &name, &version, false).await?;
        let mut integrities = hashes_of(&lock, &name, &version);
        integrities.sort();
        integrities.dedup();
        let flags = ["--no-build", "--no-deps", "--format", "pylock.toml"];
        let fits = compile_to(ctx, &work, (&name, &version), "pylock.toml", &flags).await?;
        let mut fits = wheels_of(&fits, &name, &version).into_iter();
        let wheel = fits.find(|wheel| integrities.contains(wheel));
        let integrity = wheel.ok_or_else(|| failed("uv_wheel"))?;
        ctx.ledger
            .observe(Runner::Uvx, &name, &version, &integrities)?;
        Ok(Resolved {
            lock: crate::lock::uv(&lock).ok_or_else(|| unpinned("lock_source"))?,
            bins: vec![name.clone()],
            name,
            version,
            integrity,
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
