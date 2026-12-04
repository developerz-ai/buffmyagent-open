//! Red-team case (slice 19): a pooled connection never crosses its security scope.
//!
//! The attacker controls: a second org with the same connection id calling the same host, a
//! rotated secret, a second database role on the same server, a proxied caller, and whatever a
//! SQL session can `SET`. The executor must give none of them the other's connection or session.
//! Evidence: the connections the test server accepted, the session pids the database answered,
//! and the setting the next caller reads. On both targets: the sidecar's cloud profile and the
//! helper's.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

#[path = "../../bma-exec/tests/pool_support/mod.rs"]
mod pool_support;

#[path = "../../bma-exec/tests/sql_support/mod.rs"]
mod sql_support;

use std::convert::Infallible;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bma_broker::pool::{Bounds, HttpKey, HttpScope, Pool, Pooled, ProxyKey, SecretVersion, Site};
use bma_broker::{Broker, Profile};
use bma_exec::{ExecResult, Executor, Status};
use bma_types::{ConnectionId, OrgId};
use bma_vault::Injection;
use exec_support::{
    CONNECTION, ORG, bytes, executor, http_request, item_id, sealed_version, with_secret,
};
use pool_support::{KeepAlive, keep_alive};
use serde_json::{Value, json};
use support::{BOUND_IP, Net, Pki};

const HOST: &str = "api.example.com";
const URL: &str = "https://api.example.com/v1/me";
const OTHER_ORG: &str = "0192f0c0-1111-7000-8000-0000000000ff";

/// Both targets: the sidecar's broker and the helper's.
fn profiles() -> [Profile; 2] {
    [
        Profile::Cloud { deny: Vec::new() },
        Profile::Helper {
            local_marked: false,
        },
    ]
}

async fn world(profile: Profile) -> (Executor, KeepAlive) {
    let pki = Pki::new();
    let server = keep_alive(pki.server(&[HOST], &[b"http/1.1"]), Duration::ZERO).await;
    let net = Arc::new(Net::default());
    net.answer(HOST, &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    let broker = Broker {
        resolver: net.clone(),
        connect: net,
        trust: pki.trust(),
        profile,
    };
    (executor(broker, "replica-a"), server)
}

async fn run(exec: &Executor, request: &Value) -> ExecResult {
    let result = exec.run_json(&bytes(request)).await;
    assert_eq!(result.status, Status::Ok, "{result:?}");
    result
}

/// No secret: org and connection are the only scope.
fn public_call(org: &str) -> Value {
    let mut request = http_request(URL, &[HOST]);
    request["org"] = json!(org);
    request
}

fn secret_call(version: u64) -> Value {
    let item = item_id(1);
    let value = format!("canary-pool-bearer-v{version}-0001");
    let sealed = sealed_version(item, version, value.as_bytes(), &[HOST], Injection::Bearer);
    with_secret(http_request(URL, &[]), item, vec![sealed])
}

#[tokio::test]
async fn an_http_connection_never_crosses_org_or_secret_version() {
    for profile in profiles() {
        let (exec, server) = world(profile).await;
        // Same org twice: the connection is reused, which is what makes the rest meaningful.
        run(&exec, &public_call(ORG)).await;
        run(&exec, &public_call(ORG)).await;
        assert_eq!(server.accepted(), 1, "reuse inside one scope");
        // Same host, same connection id, another org: a connection of its own.
        run(&exec, &public_call(OTHER_ORG)).await;
        assert_eq!(server.accepted(), 2, "no reuse across orgs");
        // A secret, then its rotation: each version its own connection, the credential written
        // per request.
        run(&exec, &secret_call(1)).await;
        run(&exec, &secret_call(1)).await;
        assert_eq!(
            server.accepted(),
            3,
            "no reuse between a public call and a secret one"
        );
        run(&exec, &secret_call(2)).await;
        assert_eq!(server.accepted(), 4, "no reuse across secret versions");
        run(&exec, &public_call(ORG)).await;
        assert_eq!(
            server.accepted(),
            4,
            "the public connection is still the org's own"
        );
        let auth: Vec<bool> = server
            .seen
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|(_, auth, _)| auth.is_some())
            .collect();
        assert_eq!(auth, [false, false, false, true, true, true, false]);
    }
}

struct Conn;

impl Pooled for Conn {}

#[tokio::test]
async fn a_key_that_differs_only_by_proxy_never_shares() {
    let pool: Pool<HttpKey, Conn> = Pool::new(Bounds::http(Site::Sidecar));
    let opened = AtomicUsize::new(0);
    let key = |proxy: Option<ProxyKey>| HttpKey {
        scope: HttpScope {
            org: OrgId::from_str(ORG).unwrap(),
            connection: ConnectionId::from_str(CONNECTION).unwrap(),
            secret: Some(SecretVersion {
                item: item_id(1),
                version: 1,
            }),
            proxy,
        },
        host: HOST.into(),
        port: 443,
        pin: vec![BOUND_IP.parse().unwrap()],
    };
    let proxy = |version| ProxyKey {
        id: "0192f0c0-5555-7000-8000-000000000005".into(),
        secret_version: version,
        item: None,
        route: [0; 32],
    };
    for wanted in [None, Some(proxy(1)), Some(proxy(2)), None, Some(proxy(1))] {
        let checkout = pool
            .acquire(key(wanted), || async {
                opened.fetch_add(1, Ordering::SeqCst);
                Ok::<_, Infallible>(Conn)
            })
            .await
            .unwrap();
        checkout.lease.release(checkout.conn);
    }
    assert_eq!(
        opened.load(Ordering::SeqCst),
        3,
        "direct, proxy v1, proxy v2"
    );
}

mod sql {
    use super::sql_support::{Login, PASSWORD, admin, helper, request, run, unique};
    use serde_json::{Value, json};

    /// The first value of the first row.
    fn first(result: &bma_exec::ExecResult) -> Value {
        assert_eq!(result.status, bma_exec::Status::Ok, "{result:?}");
        result.sql.as_ref().unwrap().rows_inline[0][0].clone()
    }

    #[tokio::test]
    async fn a_postgres_session_never_crosses_roles_and_a_set_is_gone_for_the_next_caller() {
        let Some(mut db) = admin::pg().await else {
            return;
        };
        let (reader, writer) = (unique("bma_reader"), unique("bma_writer"));
        for role in [&reader, &writer] {
            db.exec(&format!("CREATE ROLE {role} LOGIN PASSWORD '{PASSWORD}'"))
                .await;
        }
        let exec = helper();
        let login = |user| Login {
            host: "127.0.0.1",
            port: db.port,
            database: &db.database,
            user,
        };
        let pid = |user| {
            request(
                "postgres",
                "write",
                &login(user),
                "SELECT pg_backend_pid()",
                json!([]),
                json!({}),
            )
        };
        let reader_pid = first(&run(&exec, &pid(&reader)).await);
        assert_eq!(
            first(&run(&exec, &pid(&reader)).await),
            reader_pid,
            "reuse inside one role"
        );
        let writer_pid = first(&run(&exec, &pid(&writer)).await);
        assert_ne!(writer_pid, reader_pid, "no reuse across roles");
        let set = "SELECT set_config('bma.leak', 'from-the-first-caller', false)";
        run(
            &exec,
            &request(
                "postgres",
                "write",
                &login(&writer),
                set,
                json!([]),
                json!({}),
            ),
        )
        .await;
        let read = "SELECT current_setting('bma.leak', true)";
        let next = run(
            &exec,
            &request(
                "postgres",
                "write",
                &login(&writer),
                read,
                json!([]),
                json!({}),
            ),
        )
        .await;
        let leaked = first(&next);
        assert!(
            leaked.is_null() || leaked == json!(""),
            "the SET survived: {leaked}"
        );
        assert_eq!(
            first(&run(&exec, &pid(&writer)).await),
            writer_pid,
            "on the same session"
        );
    }

    #[tokio::test]
    async fn a_mysql_session_is_never_reused() {
        let Some(mut db) = admin::mysql().await else {
            return;
        };
        let user = unique("bma_my");
        for statement in [
            format!("CREATE DATABASE {user}_db"),
            format!("CREATE USER '{user}'@'%' IDENTIFIED BY '{PASSWORD}'"),
            format!("GRANT SELECT ON {user}_db.* TO '{user}'@'%'"),
        ] {
            db.exec(&statement).await;
        }
        let exec = helper();
        let database = format!("{user}_db");
        let login = Login {
            host: "127.0.0.1",
            port: db.port,
            database: &database,
            user: &user,
        };
        let id = || {
            request(
                "mysql",
                "write",
                &login,
                "SELECT CONNECTION_ID()",
                json!([]),
                json!({}),
            )
        };
        let one = first(&run(&exec, &id()).await);
        let two = first(&run(&exec, &id()).await);
        assert_ne!(
            one, two,
            "sqlx cannot reset a MySQL session: it is closed, never reused"
        );
    }
}
