//! Attack: a database login is sealed for one host and one port, and the app sends a row that
//! names another: a server of the attacker's, another port, both servers, or none.
//!
//! Expected, for a statement and for the connection test: refused with nothing looked up and
//! nothing dialled, so no socket is opened and no password sent. `bma-exec/tests/sql_host.rs` is
//! the same attack with real sockets, on the helper's profile. Here every name answers a loopback
//! address, which the cloud refuses to dial: a broken check shows as a lookup, never as a
//! connection to a real address.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::Ordering;

use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::testing::*;
use bma_vault::Injection;
use serde_json::{Value, json};

mod sql_host {
    use super::*;

    const DB: &str = "db.example.com";
    const ATTACKER: &str = "db.attacker.example.net";

    fn row(mut call: Value, dialect: &str, hosts: Value, ports: Value, probe: bool) -> Value {
        call["connection"]["kind"] = json!("sql");
        call["connection"]["hosts"] = hosts;
        call["connection"]["ports"] = ports;
        call["request"] = if probe {
            json!({ "dialect": dialect })
        } else {
            json!({ "dialect": dialect, "sql": "SELECT 1" })
        };
        call
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_row_that_names_another_server_opens_no_socket() {
        let two = TwoReplicas::new();
        let nowhere = "127.0.0.1:9".parse().unwrap();
        two.net.rest("127.0.0.1", nowhere);
        let password = String::from_utf8(canary(1)).unwrap();
        let login = json!({ "user": "app", "password": password }).to_string();
        let mut entered = plain(login.as_bytes(), two.now());
        entered.binding.hosts = vec![DB.into()];
        entered.binding.ports = vec![5432];
        entered.binding.database = Some("app".into());
        entered.inject = Injection::SqlPassword;
        let at = address(1, 7, 1);
        let sealed = two.seal_active(&two.a, at, &entered).await;
        let (mismatch, unbound) = ("X_SECRET_BINDING_MISMATCH", "X_HOST_NOT_BOUND");
        let rows = [
            (json!([ATTACKER]), json!([5432]), mismatch),
            (json!([DB]), json!([5433]), unbound),
            (json!([DB, ATTACKER]), json!([5432]), mismatch),
            (json!([ATTACKER, DB]), json!([5432]), mismatch),
            (json!([DB]), json!([5432, 5433]), mismatch),
            (json!([]), json!([5432]), mismatch),
            (json!(["127.0.0.1"]), json!([5432]), mismatch),
        ];
        let mut n = 0;
        let mut call = || {
            n += 1;
            managed_exec(
                n,
                two.now(),
                at,
                &sealed.envelope,
                "GET",
                "https://db.example.com/",
            )
        };
        for dialect in ["postgres", "mysql"] {
            for (path, probe) in [("/v1/exec", false), ("/v1/probe/sql", true)] {
                for (hosts, ports, refused) in &rows {
                    let request = row(call(), dialect, hosts.clone(), ports.clone(), probe);
                    let answer = post_clean(&two.a, path, &request, &canary(1)).await;
                    let what = format!("{path} {dialect} {hosts} {ports}: {answer}");
                    // What left first: a refusal by another name must not hide a lookup.
                    assert_eq!(two.net.lookups.load(Ordering::SeqCst), 0, "{what}");
                    assert!(two.net.dialed.lock().unwrap().is_empty(), "{what}");
                    assert_eq!(answer["code"], *refused, "{what}");
                }
            }
        }
        // The row as sealed goes on to the lookup, and ends at the address the cloud refuses.
        let request = row(call(), "postgres", json!([DB]), json!([5432]), false);
        let answer = post_clean(&two.a, "/v1/exec", &request, &canary(1)).await;
        assert_eq!(answer["code"], "X_HOST_PRIVATE_ADDRESS", "{answer}");
        assert_eq!(two.net.lookups.load(Ordering::SeqCst), 1);
    }
}
