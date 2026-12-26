//! The phase 5 promise, end to end on a real Postgres: a destructive statement released by a
//! proof the cloud signed itself, by a replayed proof (also after a restart), or by `attended`
//! plus `confirmed_by_user` from an `agent` token never runs. The proof of the pinned key does
//! run, once, so the test cannot pass by refusing everything.
//!
//! The database is `BMA_TEST_PG_ADMIN_URL` (a throwaway server's superuser URL), as in
//! `crates/bma-exec/tests/sql_support/`: skipped with a note when unset, failed when
//! `BMA_TEST_SQL_REQUIRED=1`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Drives the daemon over its Unix socket; the Windows named pipe is not built yet.
#![cfg(unix)]

mod support;

use bma_approval::approvers::{Format, Signature};
use bma_approval::encoding::b64u;
use bma_approval::proof::ProofKind;
use bma_approval::sig::key_id;
use bma_approval::{ApprovalProof, Tier};
use bma_canon::{RequestContext, SecretRole, SecretUse};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature as Ecdsa, SigningKey};
use p256::pkcs8::EncodePublicKey;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::{AssertSqlSafe, ConnectOptions};
use support::exec::{AGENT, CONNECTION, PERSON, PROJECT, sql_exec, sql_login};
use support::node::{Device, envelope};
use support::seed::{enrol, mark_local, pin};
use support::{ORG_A, World};

const PASSWORD: &str = "not-a-real-db-password-0006";

fn admin_url() -> Option<String> {
    match std::env::var("BMA_TEST_PG_ADMIN_URL") {
        Ok(url) if !url.is_empty() => Some(url),
        _ if std::env::var("BMA_TEST_SQL_REQUIRED").as_deref() == Ok("1") => {
            panic!("BMA_TEST_PG_ADMIN_URL is not set and BMA_TEST_SQL_REQUIRED=1")
        }
        _ => {
            eprintln!("skipped: BMA_TEST_PG_ADMIN_URL is not set");
            None
        }
    }
}

async fn exec(admin: &mut PgConnection, sql: &str) {
    sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
        .execute(&mut *admin)
        .await
        .unwrap();
}

async fn rows(admin: &mut PgConnection, table: &str) -> i64 {
    let query = sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {table}")));
    query.fetch_one(&mut *admin).await.unwrap()
}

/// A request proof over the canonical request the executor will build for `call`.
fn proof(key: &SigningKey, call: &Value, port: u16, database: &str) -> Value {
    let context = RequestContext {
        org: call["org"].as_str().unwrap().to_owned(),
        project: PROJECT.to_owned(),
        connection: CONNECTION.to_owned(),
        actor: format!("agent:{AGENT}"),
        run: None,
        nonce: call["nonce"].as_str().unwrap().to_owned(),
        exp: call["exp"].as_u64().unwrap(),
        secrets: vec![SecretUse::new(
            SecretRole::Connection,
            call["items"][0]["item_id"].as_str().unwrap().to_owned(),
            call["items"][0]["version"].as_u64().unwrap(),
        )],
    };
    let url = format!("postgres://127.0.0.1:{port}/{database}");
    let sql = call["request"]["sql"].as_str().unwrap();
    let canonical = bma_canon::sql_request(&context, &url, sql, &[], None).unwrap();
    let bytes = canonical.canonical_bytes().unwrap();
    let spki = key.verifying_key().to_public_key_der().unwrap().into_vec();
    let signature: Ecdsa = key.sign(&bytes);
    let signed = Signature {
        fmt: Format::P256,
        user: PERSON.to_owned(),
        key: key_id(&spki),
        nonce32: None,
        authenticator_data: None,
        client_data_json: None,
        sig: b64u(signature.to_der().as_bytes()),
    };
    let proof = ApprovalProof {
        v: 1,
        kind: ProofKind::Request,
        canonical: String::from_utf8(bytes).unwrap(),
        statement: None,
        signatures: vec![signed],
        quorum: 1,
    };
    serde_json::to_value(proof).unwrap()
}

async fn send(device: &mut Device, call: &Value) -> Value {
    device.request(envelope("exec", call.clone())).await["body"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_pinned_keys_proof_runs_and_only_once() {
    let Some(url) = admin_url() else { return };
    let options: PgConnectOptions = url.parse().unwrap();
    let (port, database) = (
        options.get_port(),
        options.get_database().unwrap_or("postgres").to_owned(),
    );
    let mut admin = options.connect().await.unwrap();
    let suffix = std::process::id();
    let (role, table) = (
        format!("hd06_role_{suffix}"),
        format!("hd06_accounts_{suffix}"),
    );
    exec(
        &mut admin,
        &format!("DROP TABLE IF EXISTS {table}; DROP ROLE IF EXISTS {role}"),
    )
    .await;
    exec(
        &mut admin,
        &format!("CREATE ROLE {role} LOGIN PASSWORD '{PASSWORD}'"),
    )
    .await;
    exec(
        &mut admin,
        &format!("CREATE TABLE {table} (id int); INSERT INTO {table} VALUES (1), (2), (3)"),
    )
    .await;
    exec(&mut admin, &format!("GRANT ALL ON {table} TO {role}")).await;

    let world = World::new().await;
    let approver = SigningKey::from_slice(&[11; 32]).unwrap();
    let cloud_key = SigningKey::from_slice(&[12; 32]).unwrap();
    let seeded = enrol(
        &world,
        "acme",
        ORG_A,
        vec![pin(&approver, "phone-1", Tier::High)],
    );
    mark_local(&world, &seeded, CONNECTION);
    let mut helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;
    let item = sql_login(ORG_A, &seeded.vault, port, &database, &role, PASSWORD);
    let delete = format!("DELETE FROM {table}");

    // 1. A proof signed by the cloud's own key.
    let mut forged = sql_exec(ORG_A, item.clone(), port, &delete, true);
    forged["approval"] = proof(&cloud_key, &forged, port, &database);
    let result = send(&mut device, &forged).await;
    assert_eq!(result["code"], "X_HELPER_APPROVAL_REFUSED", "{result}");
    assert_eq!(result["cause"], "unknown_key");
    assert_eq!(rows(&mut admin, &table).await, 3);

    // 2. Attended and confirmed, from an agent token, no proof.
    let mut claimed = sql_exec(ORG_A, item.clone(), port, &delete, true);
    claimed["consent"] = json!({ "attended": true, "confirmed_by_user": true });
    let result = send(&mut device, &claimed).await;
    assert_eq!(result["code"], "X_HELPER_APPROVAL_REFUSED", "{result}");
    assert_eq!(result["cause"], "missing");
    assert_eq!(rows(&mut admin, &table).await, 3);

    // 3. The pinned key's proof runs, once.
    let mut valid = sql_exec(ORG_A, item.clone(), port, &delete, true);
    valid["approval"] = proof(&approver, &valid, port, &database);
    let result = send(&mut device, &valid).await;
    assert_eq!(result["status"], "ok", "{result}");
    assert_eq!(rows(&mut admin, &table).await, 0);
    exec(&mut admin, &format!("INSERT INTO {table} VALUES (4), (5)")).await;

    // 4. The same call again, and the same proof under a fresh request id.
    let result = send(&mut device, &valid).await;
    assert_eq!(result["code"], "X_BROKER_REQUEST_REPLAYED", "{result}");
    let mut again = valid.clone();
    again["id"] = json!(support::exec::ulid());
    let result = send(&mut device, &again).await;
    assert_eq!(result["code"], "X_HELPER_APPROVAL_REFUSED", "{result}");
    assert_eq!(result["cause"], "replayed");
    assert_eq!(rows(&mut admin, &table).await, 2);

    // 5. After a restart: the ledger is on disk.
    let _ = bma_daemon::ipc::ask(&helper.socket, "stop").await;
    assert!(helper.child.wait().await.unwrap().success());
    helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;
    again["id"] = json!(support::exec::ulid());
    let result = send(&mut device, &again).await;
    assert_eq!(result["code"], "X_HELPER_APPROVAL_REFUSED", "{result}");
    assert_eq!(result["cause"], "replayed");
    assert_eq!(rows(&mut admin, &table).await, 2);

    assert!(helper.stop().await.success());
    exec(&mut admin, &format!("DROP TABLE {table}; DROP ROLE {role}")).await;
}
