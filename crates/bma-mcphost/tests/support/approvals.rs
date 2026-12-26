//! How a world stands for a person at the machine: runners on, the fake server's directory
//! listed, and each pin a test sends approved right before it is sent, through the functions
//! `buffmyagent stdio` calls (`bma_mcphost::local`).

use bma_capability::{Cancel, Capability, Ctx};
use bma_mcphost::local;
use bma_mcphost::message::ServerSpec;
use bma_mcphost::pin::Runner;
use bma_sandbox::Open;
use serde_json::Value;

use super::{World, resolve_body};

impl World {
    /// Every runner on and the fake server's directory listed, as a person would at the machine.
    pub fn enable_runners(&mut self) {
        let dir = &self.scope.dirs.enrolment;
        for runner in [Runner::Npx, Runner::Uvx, Runner::Docker, Runner::Binary] {
            local::set_runner(dir, runner, true).unwrap();
        }
        local::add_binary_dir(dir, &self.dir.path().join("bin")).unwrap();
        // Whatever the kernel under the tests leaves open, this person agreed to. Elsewhere than on
        // Linux nothing holds yet, and they agreed to that.
        local::agree(dir, &[Open::Signals], !cfg!(target_os = "linux")).unwrap();
    }

    /// Approves `server` for `connection` here, as `buffmyagent stdio pins add` does.
    pub fn approve(&self, connection: &str, server: &Value) {
        let spec: ServerSpec = serde_json::from_value(server.clone()).unwrap();
        let approval = local::Approval::of(connection.parse().unwrap(), &spec, None);
        local::add_pin(&self.scope.dirs.enrolment, &approval).unwrap();
    }

    /// Approves the body's pin when this world approves and the pin is one a person could approve.
    /// An `npx` or `uvx` pin is approved with the lock digest `mcp.resolve` answers, as the
    /// person would paste it; each is resolved once per world.
    pub(crate) async fn approve_sent(&mut self, t: &str, body: &Value) {
        if !self.approves || !matches!(t, "mcp.list" | "mcp.call") {
            return;
        }
        let (Some(connection), Some(server)) = (body["connection"].as_str(), body.get("server"))
        else {
            return;
        };
        let Ok(spec) = serde_json::from_value::<ServerSpec>(server.clone()) else {
            return;
        };
        let Ok(connection) = connection.parse() else {
            return;
        };
        let lock = match spec.runner {
            Runner::Npx | Runner::Uvx => self.lock_of(&spec).await,
            _ => None,
        };
        let _ = local::add_pin(
            &self.scope.dirs.enrolment,
            &local::Approval::of(connection, &spec, lock),
        );
    }

    async fn lock_of(&mut self, spec: &ServerSpec) -> Option<String> {
        let key = format!("{} {} {}", spec.runner.name(), spec.package, spec.version);
        if let Some(lock) = self.locks.get(&key) {
            return Some(lock.clone());
        }
        let version = (!spec.version.is_empty()).then_some(spec.version.as_str());
        let Value::Object(body) = resolve_body(spec.runner.name(), &spec.package, version) else {
            return None;
        };
        let ctx = Ctx {
            scope: &self.scope,
            cancel: Cancel::never(),
        };
        let resolved = self.mcp.handle(&ctx, "mcp.resolve", body).await.ok()?;
        let lock = resolved.get("lock")?.as_str()?.to_owned();
        self.locks.insert(key, lock.clone());
        Some(lock)
    }
}
