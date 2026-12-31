//! The `docker` runner: an image by digest, never by tag.
//!
//! - resolve: `docker pull <image>:<tag>`, then the image's repo digest for that name.
//! - install: `docker pull <image>@sha256:<hex>`.
//! - launch: `docker run --rm -i --pull=never --name <ours> -e NAME ... <image>@sha256:<hex> <args>`.
//!   A secret reaches the container by name only (`-e NAME`, the value taken from the docker
//!   CLI's own environment): no value is ever an argument.
//!
//! Every flag is written here, and no definition can add one: `docker run` reads none after the
//! image, where the server's own arguments go, and the image and the names of variables cannot
//! look like one ([`crate::names`], [`crate::env`]). So no container gets a folder, a device or a
//! socket of this machine (`tests/docker_flags.rs`).
//!
//! The container runs under the docker daemon, not in the server's process group: stopping the
//! CLI's group does not stop it, so a stop also runs `docker rm -f <name>` ([`remove`]).

use std::path::PathBuf;
use std::time::Duration;

use bma_broker::Refusal;
use bma_proc::{Spawner, probe};
use serde_json::Value;

use super::npx::COMMAND_TIMEOUT;
use super::{Ctx, Launch, Prepared, Resolved, discard, failed, finish, os_args, prepare_dir};
use crate::command::{Commands, How};
use crate::command::{fresh_dir, run};
use crate::config::Config;
use crate::local::LockRule;
use crate::pin::{Pin, Runner, package_version};
use crate::secret_env::base;

fn digest_of(text: &str, image: &str) -> Option<String> {
    let digests: Vec<String> = serde_json::from_str::<Value>(text.trim())
        .ok()?
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    let names = [
        image.to_owned(),
        format!("docker.io/{image}"),
        format!("docker.io/library/{image}"),
    ];
    digests.iter().find_map(|entry| {
        let (name, digest) = entry.split_once("@sha256:")?;
        let ok = names.iter().any(|n| n == name)
            && digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        ok.then(|| format!("sha256:{digest}"))
    })
}

/// Pulls `image:tag` and answers its digest.
///
/// # Errors
///
/// `X_HELPER_MCP_UNPINNED` for an image or tag that is not plain; `X_HELPER_UNSUPPORTED` when
/// `docker` is missing, fails, or names no digest for the image.
pub async fn resolve(ctx: &Ctx<'_>, image: &str, tag: &str) -> Result<Resolved, Refusal> {
    let (image, tag) = package_version(Runner::Docker, image, tag)?;
    let docker = ctx.tool("docker")?;
    let work = fresh_dir(ctx.scratch, "resolve")?;
    let reference = format!("{image}:{tag}");
    let result = async {
        let env = || base(ctx.config, work.path());
        let ran = run(
            &ctx.how(),
            docker.clone(),
            os_args(["pull", "--quiet", &reference]),
            env()?,
            work.clone(),
            COMMAND_TIMEOUT,
        )
        .await?;
        if !ran.ok() {
            return Err(failed("docker_pull"));
        }
        let ran = run(
            &ctx.how(),
            docker,
            os_args([
                "image",
                "inspect",
                "--format",
                "{{json .RepoDigests}}",
                &reference,
            ]),
            env()?,
            work.clone(),
            COMMAND_TIMEOUT,
        )
        .await?;
        let text = String::from_utf8_lossy(&ran.stdout).into_owned();
        let integrity = digest_of(&text, &image)
            .filter(|_| ran.ok())
            .ok_or_else(|| failed("docker_digest"))?;
        Ok(Resolved {
            name: image.clone(),
            version: tag.clone(),
            integrity: integrity.clone(),
            integrities: vec![integrity],
            bins: Vec::new(),
            lock: String::new(),
        })
    }
    .await;
    discard(work.path());
    result
}

fn by_digest(pin: &Pin) -> String {
    format!("{}@{}", pin.package, pin.integrity.text())
}

/// Pulls the pinned digest.
///
/// # Errors
///
/// `X_HELPER_UNSUPPORTED` when `docker` is missing or the pull fails.
pub async fn install(ctx: &Ctx<'_>, pin: &Pin) -> Result<PathBuf, Refusal> {
    let dir = ctx.install_dir(pin);
    let Prepared::Fresh(work) = prepare_dir(ctx, pin, &LockRule::Any)? else {
        return Ok(dir);
    };
    let result = async {
        let ran = run(
            &ctx.how(),
            ctx.tool("docker")?,
            os_args(["pull".to_owned(), "--quiet".to_owned(), by_digest(pin)]),
            base(ctx.config, &dir)?,
            work.clone(),
            COMMAND_TIMEOUT,
        )
        .await?;
        if !ran.ok() {
            return Err(failed("docker_pull"));
        }
        finish(&dir, "")
    }
    .await;
    if result.is_err() {
        discard(&dir);
    }
    result.map(|()| dir)
}

/// The container name of server `slug`.
#[must_use]
pub fn container_name(slug: &str) -> String {
    format!("bma-mcp-{slug}")
}

/// `docker run` of the pinned digest.
///
/// # Errors
///
/// `X_HELPER_UNSUPPORTED` when `docker` is missing.
pub fn launch(ctx: &Ctx<'_>, pin: &Pin, names: &[String], slug: &str) -> Result<Launch, Refusal> {
    let program = ctx.tool("docker")?;
    let name = container_name(slug);
    let mut args: Vec<String> = ["run", "--rm", "-i", "--pull=never", "--name", &name]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    for var in names {
        args.push("-e".into());
        args.push(var.clone());
    }
    args.push(by_digest(pin));
    args.extend(pin.args.iter().cloned());
    Ok(Launch {
        program,
        args: os_args(args),
        container: Some(name),
    })
}

/// Removes a server's container (`docker rm -f`), bounded: `true` once `docker` confirms it (or
/// says there is no such container). Owns its inputs: it runs from a server's stop, after the
/// request that started it is gone.
pub async fn remove(spawner: Spawner, config: Config, scratch: PathBuf, container: String) -> bool {
    let removed = async {
        let docker = probe::find("docker", &config.runner_dirs)?;
        let work = fresh_dir(&scratch, "rm")?;
        // Untracked and never cancelled: it runs from a server's stop, which a kill awaits.
        let commands = Commands::default();
        let how = How {
            spawner: &spawner,
            commands: &commands,
            cancel: bma_capability::Cancel::never(),
            tag: crate::command::Tag::default(),
            sandbox: bma_proc::Sandbox::Off,
        };
        let ran = run(
            &how,
            docker,
            os_args(["rm", "-f", container.as_str()]),
            base(&config, work.path())?,
            work.clone(),
            Duration::from_secs(4),
        )
        .await;
        discard(work.path());
        ran
    };
    let ran: Result<_, Refusal> = removed.await;
    let gone = ran.is_ok_and(|ran| ran.ok());
    if !gone {
        tracing::warn!("a stdio server's container could not be removed");
    }
    gone
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_digest_of_this_image_is_taken() {
        let hex = "a".repeat(64);
        let text = format!(r#"["other/image@sha256:{hex}","example/server@sha256:{hex}"]"#);
        assert_eq!(
            digest_of(&text, "example/server"),
            Some(format!("sha256:{hex}"))
        );
        assert_eq!(digest_of(&text, "example/missing"), None);
        assert_eq!(
            digest_of(r#"["example/server@sha256:zz"]"#, "example/server"),
            None
        );
    }
}
