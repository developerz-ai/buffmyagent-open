//! The `sql` kind's test support of `bma-exec` (read in place: the same executor, sealed logins,
//! requests and admin connections), and a [`TestHost`] that lends executors the way the daemon
//! does: the local profile only for a connection marked in `local.json`. Made-up values only.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../../bma-exec/tests/sql_support/mod.rs"]
pub mod sql;

use std::str::FromStr;
use std::sync::Arc;

use bma_capability::{BoxFuture, Cancel, Ctx, Dirs, Host, Json, Scope, Shutdown, Stopped};
use bma_egress::LocalMarks;
use bma_exec::Executor;
use bma_types::{Code, ConnectionId, OrgId};
use serde_json::Value;

/// A teammate of [`sql::PERSON`].
pub const MATE: &str = "0192f0c0-4444-7000-8000-000000000009";

/// Lends the helper's executors per `local.json` in `dir`, sealed with a test key (`seal`).
pub struct TestHost {
    pub seal: Arc<dyn bma_egress::seal::Seal>,
    pub dir: tempfile::TempDir,
}

impl Host for TestHost {
    fn executor(&self, connection: ConnectionId) -> Arc<Executor> {
        let marks = LocalMarks::load(self.dir.path());
        let profile = bma_dbbridge::target::profile(&marks, connection);
        Arc::new(sql::executor(profile, Arc::new(sql::Script::default())))
    }

    fn stop<'a>(&'a self, _reason: &'a Shutdown) -> BoxFuture<'a, Vec<(&'static str, Stopped)>> {
        Box::pin(async { Vec::new() })
    }

    fn paused(&self) -> Option<String> {
        None
    }

    fn set_paused(&self, _pause: Option<String>) -> Result<(), Code> {
        Ok(())
    }
}

/// An enrolment directory whose owner (its first active pairing pin) is [`sql::PERSON`], with a
/// key and a ledger for its sealed files.
pub fn host() -> Arc<TestHost> {
    let dir = tempfile::tempdir().unwrap();
    let pins = format!(
        r#"{{"pins":[{{"device":"pk","user":"{}","name":"a passkey","keys":[],"added_by":"pair"}}],"origins":[],"rp_id":"x"}}"#,
        sql::PERSON
    );
    let key = bma_approval::sealed::MacKey::new([7; 32]);
    let seal = bma_egress::seal::open_in(dir.path(), key).unwrap();
    let file = bma_approval::sealed::seal(seal.key(), pins.as_bytes());
    std::fs::write(dir.path().join("pins.json"), &file).unwrap();
    let sha = bma_approval::encoding::sha256_hex(&file);
    seal.ledger().set_anchor("pins.json", &sha).unwrap();
    Arc::new(TestHost { seal, dir })
}

/// Marks the test connection local in `host`'s `local.json`, with the loopback host the tests'
/// databases listen on.
pub fn mark(host: &TestHost) {
    mark_hosts(host, &["127.0.0.1"]);
}

/// Marks the test connection local with exactly `hosts`.
pub fn mark_hosts(host: &TestHost, hosts: &[&str]) {
    let id = ConnectionId::from_str(sql::CONNECTION).unwrap();
    let hosts: Vec<String> = hosts.iter().map(|h| (*h).to_owned()).collect();
    bma_egress::local::add(host.dir.path(), id, &hosts).unwrap();
}

/// The scope of `host`'s enrolment.
pub fn scope(host: &Arc<TestHost>) -> Scope {
    let weak: std::sync::Weak<dyn Host> = Arc::downgrade(&(Arc::clone(host) as Arc<dyn Host>));
    Scope {
        org: OrgId::from_str(sql::ORG).unwrap(),
        org_slug: "acme".into(),
        helper_id: "hlp_acme".into(),
        dirs: Dirs {
            enrolment: host.dir.path().to_path_buf(),
            state: host.dir.path().join("state"),
        },
        host: weak,
    }
}

/// Sends `db.probe` with `body` through the capability, as the daemon would.
pub async fn db_probe(
    scope: &Scope,
    body: &Value,
    cancel: Cancel,
) -> Result<Json, bma_capability::Refusal> {
    let capability = bma_dbbridge::probe::DbProbe;
    let ctx = Ctx { scope, cancel };
    let Value::Object(body) = body.clone() else {
        panic!("not an object")
    };
    bma_capability::Capability::handle(&capability, &ctx, "db.probe", body).await
}

/// `call` as a probe: the same request with `{ "dialect": ... }` only.
pub fn as_probe(mut call: Value, dialect: &str) -> Value {
    call["request"] = serde_json::json!({ "dialect": dialect });
    call
}

/// `call` with its sealed item's `allow_private` set to `allow_private`.
pub fn sealed_flag(mut call: Value, login: &sql::Login<'_>, allow_private: bool) -> Value {
    call["items"] = serde_json::json!([sql::sealed_login(sql::item_id(1), login, allow_private)]);
    call
}
