//! A gated exec with no proof is refused at once with `missing`, and nothing runs later: the
//! database port never sees a connection.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Drives the daemon over its Unix socket; the Windows named pipe is not built yet.
#![cfg(unix)]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bma_approval::Tier;
use support::exec::{CONNECTION, sql_exec, sql_login};
use support::node::envelope;
use support::seed::{enrol, mark_local, pin};
use support::{ORG_A, World};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gated_exec_with_no_proof_is_refused_in_under_a_second_and_never_runs() {
    let world = World::new().await;
    let approver = p256::ecdsa::SigningKey::from_slice(&[5; 32]).unwrap();
    let seeded = enrol(
        &world,
        "acme",
        ORG_A,
        vec![pin(&approver, "phone-1", Tier::High)],
    );
    mark_local(&world, &seeded, CONNECTION);
    // A port that counts every connection: the database the call would reach.
    let database = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = database.local_addr().unwrap().port();
    let dialled = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&dialled);
    tokio::spawn(async move {
        while database.accept().await.is_ok() {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });

    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;
    let item = sql_login(
        ORG_A,
        &seeded.vault,
        port,
        "app",
        "app",
        "not-a-real-password-002",
    );
    for sql in [
        "DROP TABLE accounts",
        "DELETE FROM accounts",
        "TRUNCATE accounts",
        "SELECT 1; DROP TABLE x",
    ] {
        let started = Instant::now();
        let reply = device
            .request(envelope(
                "exec",
                sql_exec(ORG_A, item.clone(), port, sql, true),
            ))
            .await;
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{sql}: {:?}",
            started.elapsed()
        );
        let code = reply["body"]["code"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert!(
            code == "X_HELPER_APPROVAL_REFUSED" || code == "X_SQL_MULTI_STATEMENT",
            "{sql}: {reply}"
        );
        if code == "X_HELPER_APPROVAL_REFUSED" {
            assert_eq!(reply["body"]["cause"], "missing", "{sql}");
        }
    }
    // Silence never approves: wait, and the database was never reached.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(dialled.load(Ordering::SeqCst), 0);
    assert!(helper.stop().await.success());
}
