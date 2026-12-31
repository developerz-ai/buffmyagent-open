//! The four messages, the stops and the probe of [`McpHost`].
//!
//! | Message | Answer |
//! |---|---|
//! | `mcp.resolve` | `name`, `version`, `integrity`, `integrities`, `bins`, `lock` (the full lock's digest, `npx`/`uvx`). Nothing the package ships runs |
//! | `mcp.list` | `tools` (as data), `tools_sha256`, `flags: ["untrusted_content"]` |
//! | `mcp.call` | `content` inline or `handle` and `bytes`, `is_error`, `omitted`, `flags` |
//! | `mcp.stop` | `stopped`, `survivors` |
//!
//! Before anything else of `mcp.resolve`, `mcp.list` and `mcp.call` runs, [`crate::owner`]
//! decides whose call it is.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bma_broker::{Limits, Refusal};
use bma_capability::{BoxFuture, Capability, Ctx, Json, KillScope, Probe, Shutdown, Stopped};
use bma_exec::{HandleOwner, HandleSession};
use bma_proc::{StopMode, probe};
use bma_types::Code;
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::command::{fresh_dir, run};
use crate::host::{Inner, McpHost};
use crate::local::Local;
use crate::message::{CallBody, ListBody, ResolveBody, StopBody, parse};
use crate::runners::{self, discard};
use crate::secret_env::base;
use crate::start::Start;
use crate::tools::{self, Sink};

/// The runner programs reported in `hello`.
pub const RUNNERS: &[&str] = &["node", "uv", "docker"];

impl McpHost {
    async fn resolve(&self, ctx: &Ctx<'_>, body: Json) -> Result<Json, Refusal> {
        let inner = self.inner()?;
        let body: ResolveBody = parse(body)?;
        crate::owner::admit_resolve(&self.scope, &body.actor)?;
        let local = Local::load(&self.scope.dirs.enrolment)?;
        local.resolvable(body.runner, &body.package)?;
        let resolved = runners::resolve(
            &inner.ctx(&local, &ctx.cancel, &crate::command::Tag::default()),
            body.runner,
            &body.package,
            &body.version,
        )
        .await?;
        Ok(object(json!({
            "name": resolved.name,
            "version": resolved.version,
            "integrity": resolved.integrity,
            "integrities": resolved.integrities,
            "bins": resolved.bins,
            "lock": resolved.lock,
        })))
    }

    async fn list(&self, ctx: &Ctx<'_>, body: Json) -> Result<Json, Refusal> {
        let inner = self.inner()?;
        let body: ListBody = parse(body)?;
        crate::owner::admit(&self.scope, &body.actor, body.connection, &body.server.env)?;
        let pin = body.server.pin()?;
        let local = Local::load(&self.scope.dirs.enrolment)?;
        local.admit(body.connection, &body.server, &pin)?;
        let ends = Instant::now() + Limits::from(body.limits).deadline;
        let server = Start {
            inner,
            scope: &self.scope,
            connection: body.connection,
            pin: &pin,
            spec: &body.server,
            items: &body.items,
            ends,
            cancel: ctx.cancel.clone(),
            actor: &body.actor,
            exp: None,
            tag: crate::command::Tag::default(),
        }
        .server()
        .await?;
        server.in_flight.fetch_add(1, Ordering::SeqCst);
        let listed = server
            .while_running(tools::list(&server.rpc, ends, &ctx.cancel))
            .await;
        server.in_flight.fetch_sub(1, Ordering::SeqCst);
        inner.release(body.connection, pin, &server).await;
        listed
    }

    async fn call(&self, ctx: &Ctx<'_>, body: Json) -> Result<Json, Refusal> {
        let inner = self.inner()?;
        let body: CallBody = parse(body)?;
        crate::owner::admit(&self.scope, &body.actor, body.connection, &body.server.env)?;
        let pin = body.server.pin()?;
        crate::env::check(&body.server.env)?;
        let local = Local::load(&self.scope.dirs.enrolment)?;
        local.admit(body.connection, &body.server, &pin)?;
        let exec = self.scope.host()?.executor(body.connection);
        inner
            .retire_spent(body.connection, &pin, &body.server, exec.now())
            .await?;
        // The gate runs before the server is started or written to, on the params it is sent;
        // an approval is spent once the server is up, right before the write.
        let params = crate::gate::tool_params(&body)?;
        crate::gate::check(&exec, self.scope.org, &body, &params).await?;
        let limits = Limits::from(body.limits);
        let ends = Instant::now() + limits.deadline;
        let server = Start {
            inner,
            scope: &self.scope,
            connection: body.connection,
            pin: &pin,
            spec: &body.server,
            items: &body.items,
            ends,
            cancel: ctx.cancel.clone(),
            actor: &body.actor,
            exp: Some(body.exp),
            tag: crate::command::Tag {
                project: Some(body.project.id.to_string()),
                run: body.actor.run.clone(),
            },
        }
        .server()
        .await?;
        server.served(&body.project.id, body.actor.run.as_deref());
        let left = ends.saturating_duration_since(Instant::now());
        crate::gate::spend(&exec, self.scope.org, &body, left)?;
        server.in_flight.fetch_add(1, Ordering::SeqCst);
        let call = (server.rpc).call("tools/call", params.as_str(), left, ctx.cancel.clone());
        let reply = server.while_running(call).await;
        server.in_flight.fetch_sub(1, Ordering::SeqCst);
        let runner = pin.runner;
        inner.release(body.connection, pin, &server).await;
        let no_socket = || crate::browser::no_socket(&local, body.connection, runner);
        let sink = Sink {
            handles: exec.parts().handles.as_ref(),
            owner: HandleOwner {
                org: self.scope.org,
                project: body.project.id.clone(),
                session: HandleSession::of(&body.actor),
            },
            now: exec.now(),
            inline_bytes: limits.inline_bytes,
        };
        tools::call_result(crate::browser::explained(reply?, no_socket), &sink)
    }

    async fn stop_message(&self, body: Json) -> Result<Json, Refusal> {
        let inner = self.inner()?;
        let body: StopBody = parse(body)?;
        let target = body.connection;
        let stopped = inner
            .pool
            .stop_where(
                |server| target.is_none_or(|c| server.connection == c),
                |key| target.is_none_or(|c| key.connection == c),
                StopMode::Graceful,
            )
            .await;
        Ok(object(
            json!({ "stopped": stopped.stopped, "survivors": stopped.survivors }),
        ))
    }

    /// Runs `<runner> --version` for each runner found, and keeps `name version` for `hello`.
    /// The first `probe` inside a runtime starts this once by itself.
    pub async fn detect_runners(&self) -> Vec<String> {
        match &self.inner {
            Some(inner) => detect(Arc::clone(inner)).await,
            None => Vec::new(),
        }
    }
}

async fn detect(inner: Arc<Inner>) -> Vec<String> {
    let mut found = Vec::new();
    for name in RUNNERS {
        let Ok(program) = probe::find(name, &inner.config.runner_dirs) else {
            continue;
        };
        let version = async {
            let work = fresh_dir(&inner.scratch, "probe")?;
            let how = crate::command::How {
                spawner: &inner.spawner,
                commands: &inner.commands,
                cancel: bma_capability::Cancel::never(),
                tag: crate::command::Tag::default(),
                sandbox: bma_proc::Sandbox::Off,
            };
            let ran = run(
                &how,
                program,
                vec!["--version".into()],
                base(&inner.config, work.path())?,
                work.clone(),
                Duration::from_secs(5),
            )
            .await;
            discard(work.path());
            ran
        };
        let ran: Result<_, Refusal> = version.await;
        let text = ran
            .ok()
            .filter(|ran| ran.ok())
            .map(|ran| version_word(&ran.stdout));
        found.push(match text {
            Some(Some(version)) => format!("{name} {version}"),
            _ => (*name).to_owned(),
        });
    }
    if let Ok(mut cached) = inner.runners.lock() {
        cached.clone_from(&found);
    }
    found
}

/// The first word of a `--version` line that looks like a version, cut to 32 plain characters.
fn version_word(stdout: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stdout);
    let word = text
        .split_whitespace()
        .map(|w| w.trim_start_matches('v').trim_end_matches(','))
        .find(|w| w.starts_with(|c: char| c.is_ascii_digit()))?;
    let plain: String = word
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
        .take(32)
        .collect();
    (!plain.is_empty()).then_some(plain)
}

fn object(value: Value) -> Json {
    match value {
        Value::Object(map) => map,
        _ => Json::new(),
    }
}

impl Capability for McpHost {
    fn handle<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        t: &'a str,
        body: Json,
    ) -> BoxFuture<'a, Result<Json, Refusal>> {
        Box::pin(async move {
            match t {
                "mcp.resolve" => self.resolve(ctx, body).await,
                "mcp.list" => self.list(ctx, body).await,
                "mcp.call" => self.call(ctx, body).await,
                "mcp.stop" => self.stop_message(body).await,
                _ => Err(Code::HelperUnsupported.into()),
            }
        })
    }

    fn shutdown<'a>(&'a self, reason: &'a Shutdown) -> BoxFuture<'a, Stopped> {
        Box::pin(async move {
            let Some(inner) = &self.inner else {
                return Stopped::default();
            };
            match reason {
                Shutdown::Evict(items) => inner.pool.evict(items).await,
                Shutdown::Exit => inner.kill(&KillScope::All).await,
                // A project or run kill stops only the servers that served it.
                Shutdown::Kill(scope) => inner.kill(scope).await,
            }
        })
    }

    fn probe(&self) -> Probe {
        let Some(inner) = &self.inner else {
            return Probe::default();
        };
        let cached = inner.runners.lock().map(|r| r.clone()).unwrap_or_default();
        let first = !inner.detecting.swap(true, Ordering::SeqCst);
        if first && let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(detect(Arc::clone(inner)));
        }
        let mcp_runners = if cached.is_empty() {
            RUNNERS
                .iter()
                .filter(|name| probe::find(name, &inner.config.runner_dirs).is_ok())
                .map(|name| (*name).to_owned())
                .collect()
        } else {
            cached
        };
        Probe {
            mcp_runners,
            mcp_active: inner.pool.active(),
            ..Probe::default()
        }
    }
}
