//! The `sql` kind's tests: an executor with the helper's keyring on the helper or cloud profile,
//! sealed `sql_password` items, `ExecRequest` JSON, and the database the test runs against.
//!
//! A database comes from the environment (`BMA_TEST_PG_ADMIN_URL`, `BMA_TEST_MYSQL_ADMIN_URL`): a
//! superuser URL of a throwaway server, which each test uses to create its own roles, tables and
//! functions; its roles and databases are dropped when it ends ([`made`]). Without the URL a test is
//! skipped with a note, so `cargo test --workspace` passes on a machine with no database; with
//! `BMA_TEST_SQL_REQUIRED=1` (the CI `sql` job) a missing URL fails instead. Made-up values only.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod admin;
pub mod cases;
pub mod made;
pub mod removes;

use std::collections::HashMap;
use std::hash::{BuildHasher as _, Hasher as _, RandomState};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::{Broker, Direct, Lookup, Profile, Resolve, Trust};
use bma_exec::message::Dialect;
use bma_exec::{AllowAll, ExecResult, Executor, GateCheck, MemoryApprovals, MemoryHandles, Parts};
use bma_resolve::{Clock, HelperKeyring, Keyring, Opened, SealedItem};
use bma_types::{Code, ItemId, OrgId};
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::{
    Content, Injection, ItemAddress, ItemBinding, ItemPlain, Random, SecretValue, TrustedSigners,
    UserVaultKey, write_version,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub const ORG: &str = "0192f0c0-1111-7000-8000-000000000001";
pub const PROJECT: &str = "0192f0c0-2222-7000-8000-000000000002";
pub const CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000003";
pub const PERSON: &str = "0192f0c0-4444-7000-8000-000000000004";
pub const NOW: u64 = 1_900_000_000;
pub const NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAA";
/// The password of every role a test creates. Made up, and long enough to scrub.
pub const PASSWORD: &str = "not-a-real-db-password-0001";

/// Whether a write connection looks at `sql` before it commits. That another statement is not asked
/// about proves nothing about the look.
pub fn looked_at(dialect: Dialect, sql: &str) -> bool {
    let class = bma_exec::sql::classify(dialect, sql).class;
    class == "write" || class == "ddl" && dialect == Dialect::Postgres
}

/// The superuser URL of the test database in `var`, or `None` (skip) when it is not set.
pub fn admin_url(var: &str) -> Option<String> {
    match std::env::var(var) {
        Ok(url) if !url.is_empty() => Some(url),
        _ if std::env::var("BMA_TEST_SQL_REQUIRED").as_deref() == Ok("1") => {
            panic!("{var} is not set and BMA_TEST_SQL_REQUIRED=1")
        }
        _ => {
            eprintln!("skipped: {var} is not set (a throwaway database's superuser URL)");
            None
        }
    }
}

static NEXT: AtomicU32 = AtomicU32::new(0);

/// What every name of this process has in it: 48 random bits. A process id comes again, on this
/// machine and on another that uses the same server.
pub static RUN: LazyLock<String> = LazyLock::new(|| {
    // Its keys are the standard library's one source of random bits.
    let random = RandomState::new().build_hasher().finish();
    format!("{:012x}", random >> 16)
});

/// A name nobody else uses: `<prefix>_<`[`RUN`]`>_<n>`. MySQL takes 32 characters for a login.
pub fn unique(prefix: &str) -> String {
    format!("{prefix}_{}_{}", *RUN, NEXT.fetch_add(1, Ordering::SeqCst))
}

/// A fresh ULID.
pub fn ulid() -> String {
    format!(
        "01JDZ8Y4W6T3V5Q2N7K9{:06}",
        NEXT.fetch_add(1, Ordering::SeqCst)
    )
}

struct Counter(u8);

impl Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Code> {
        for byte in out {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

static WRITER: LazyLock<UserVaultKey> =
    LazyLock::new(|| UserVaultKey::generate(&mut Counter(0x44)).unwrap());
static WRITERS: LazyLock<TrustedSigners> = LazyLock::new(|| {
    let mut writers = TrustedSigners::new();
    writers.trust(WRITER.public().signing);
    writers
});
static HELPER: LazyLock<KeyPair> = LazyLock::new(|| KeyPair::derive(&[0x62; 32]).unwrap());

struct TestKeyring;

impl Keyring for TestKeyring {
    fn open(&self, item: &SealedItem) -> Result<Opened, Code> {
        HelperKeyring::new(&*HELPER as &dyn Decapsulator, &WRITERS).open(item)
    }
}

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> u64 {
        NOW
    }
}

/// Names answered from a script; every lookup is counted.
#[derive(Default)]
pub struct Script {
    pub names: Mutex<HashMap<String, Vec<IpAddr>>>,
    pub lookups: AtomicU32,
}

impl Resolve for Script {
    fn lookup<'a>(&'a self, name: &'a str) -> Lookup<'a> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let answer = self.names.lock().unwrap().get(name).cloned();
        Box::pin(async move { answer.ok_or(Code::HostDns) })
    }
}

/// An executor with the helper's keyring on `profile`, resolving through `script`.
pub fn executor(profile: Profile, script: Arc<Script>) -> Executor {
    gated(profile, script, Arc::new(AllowAll))
}

/// [`executor`] with `gate`.
pub fn gated(profile: Profile, script: Arc<Script>, gate: Arc<dyn GateCheck>) -> Executor {
    Executor::new(Parts {
        broker: Broker {
            resolver: script,
            connect: Arc::new(Direct),
            trust: Trust::bundled().unwrap(),
            profile,
        },
        keyring: Arc::new(TestKeyring),
        op: None,
        bw: None,
        clock: Arc::new(FixedClock),
        handles: Arc::new(MemoryHandles::new()),
        gate,
        approvals: Arc::new(MemoryApprovals::default()),
        replica: "test".into(),
    })
}

/// The helper, with the connection marked local at this PC: loopback databases are allowed.
pub fn helper() -> Executor {
    executor(
        Profile::Helper { local_marked: true },
        Arc::new(Script::default()),
    )
}

pub fn item_id(n: u8) -> ItemId {
    ItemId::from_str(&format!("0192f0c0-7777-7000-8000-0000000000{n:02x}")).unwrap()
}

/// Where a request connects and as whom.
pub struct Login<'a> {
    pub host: &'a str,
    pub port: u16,
    pub database: &'a str,
    pub user: &'a str,
}

/// A sealed private-vault `sql_password` item for `login`, as the request's `items` entry.
pub fn sealed_login(item: ItemId, login: &Login<'_>, allow_private: bool) -> Value {
    let value = json!({ "password": PASSWORD, "user": login.user }).to_string();
    let plain = ItemPlain {
        content: Content::Value(SecretValue::new(Zeroizing::new(value.into_bytes())).unwrap()),
        binding: ItemBinding {
            hosts: vec![login.host.to_owned()],
            ports: vec![login.port],
            allow_private,
            database: Some(login.database.to_owned()),
        },
        inject: Injection::SqlPassword,
        tags: vec!["prod".into()],
        created_by: PERSON.into(),
        created_at: 1_893_456_000,
    };
    let address = ItemAddress {
        org: OrgId::from_str(ORG).unwrap(),
        item,
        version: 1,
    };
    let version = write_version(
        &WRITER,
        &address,
        &plain,
        &[*HELPER.public_key()],
        &mut Counter(item.as_u128() as u8),
    )
    .unwrap();
    json!({
        "item_id": item.to_string(),
        "version": 1,
        "vault": "private",
        "ciphertext": URL_SAFE_NO_PAD.encode(&version.ciphertext),
        "wrap": URL_SAFE_NO_PAD.encode(&version.wraps[0]),
        "signer": URL_SAFE_NO_PAD.encode(version.signer),
        "signature": URL_SAFE_NO_PAD.encode(&version.signature),
    })
}

/// A `sql` request on a `mode` (`read` or `write`) connection with the sealed login.
pub fn request(
    dialect: &str,
    mode: &str,
    login: &Login<'_>,
    sql: &str,
    params: Value,
    limits: Value,
) -> Value {
    let item = item_id(1);
    json!({
        "v": 1,
        "id": ulid(),
        "org": ORG,
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": { "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" },
        "connection": {
            "id": CONNECTION,
            "kind": "sql",
            "scope": { "mode": mode },
            "hosts": [login.host],
            "ports": [login.port],
            "secret": {
                "reference": "bma://db-login",
                "item": item.to_string(),
                "fallback": [],
                "revoked": false,
                "expires_at": null
            }
        },
        "items": [sealed_login(item, login, true)],
        "request": { "dialect": dialect, "sql": sql, "params": params, "max_rows": null },
        "limits": limits,
        "nonce": NONCE,
        "exp": NOW + 300
    })
}

/// Runs `request` on `executor`.
pub async fn run(executor: &Executor, request: &Value) -> ExecResult {
    executor
        .run_json(&serde_json::to_vec(request).unwrap())
        .await
}

/// Probes with the request `call` on the helper.
pub async fn probe(call: &Value) -> Result<bma_exec::sql::ProbeReport, bma_broker::Refusal> {
    let parsed = bma_exec::parse(&serde_json::to_vec(call).unwrap()).unwrap();
    bma_exec::sql::probe(&helper(), &parsed).await
}

/// The result's code, for assertions.
pub fn code(result: &ExecResult) -> Option<&'static str> {
    result.code.map(Code::as_str)
}

/// No password, in any spelling the test can see, in what the executor answered.
pub fn assert_no_password(result: &ExecResult) {
    let text = serde_json::to_string(result).unwrap();
    assert!(!text.contains(PASSWORD), "the password leaked: {text}");
    assert!(!text.contains(&URL_SAFE_NO_PAD.encode(PASSWORD)), "{text}");
}
