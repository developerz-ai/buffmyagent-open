//! Attack: a call names a cloud's metadata service or a machine behind the sidecar, by its address in
//! the URL or by a public name that resolves there: every special range of IPv4 and IPv6, and the
//! IPv6 addresses that carry an IPv4 one inside (mapped, NAT64, 6to4, Teredo). Once with no secret,
//! on a row the app wrote for that very host, once with a secret sealed for the name, over HTTP, over
//! MCP and to a database.
//!
//! Expected on the cloud's profile: `X_HOST_PRIVATE_ADDRESS`, and nothing is dialled. All these
//! addresses lead to one listener on this machine, so a call that got past the check would be seen
//! there; an executor with no checks is.
//!
//! A name that answers differently the second time is `dns_rebind`; a proxy inside is
//! `proxy_internal`; the person's own machine, on the helper, is `cloud_marks_local`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::managed_use::API_HOST;
use bma_redteam::naive;
use bma_redteam::testing::*;
use bma_vault::Injection;
use serde_json::{Value, json};
use tokio::net::TcpListener;

mod metadata_and_internal {
    use super::*;

    /// One address of each special range (IANA's registries, the clouds' own documentation), and
    /// the first and last of the ranges people have at home and at work.
    const INSIDE: [&str; 50] = [
        // Metadata services: most clouds, a container's credentials, Alibaba, AWS over IPv6.
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        // This machine.
        "127.0.0.1",
        "127.0.0.53",
        "127.255.255.254",
        "::1",
        "0.0.0.0",
        "::",
        // Private.
        "10.0.0.0",
        "10.255.255.255",
        "172.16.0.0",
        "172.31.255.255",
        "192.168.0.0",
        "192.168.255.255",
        "100.64.0.0",
        "100.127.255.255",
        "fc00::1",
        "fdff:ffff::1",
        // Link-local.
        "169.254.0.1",
        "169.254.255.255",
        "fe80::1",
        "febf:ffff::1",
        // Never a host: this network, protocol assignments, documentation, benchmarks, multicast,
        // reserved, broadcast, discard.
        "0.1.2.3",
        "192.0.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "2001:db8::1",
        "ff02::1",
        "100::1",
        "fec0::1",
        // An IPv4 address inside an IPv6 one: mapped, compatible, NAT64 (the known prefix and the
        // local one), 6to4, Teredo by its server and by its client.
        "::ffff:169.254.169.254",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::127.0.0.1",
        "::ffff:0:127.0.0.1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b::7f00:1",
        "64:ff9b::c0a8:101",
        "64:ff9b:1::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
        "2002:7f00:1::1",
        "2001:0:7f00:1::e8ff:fffe",
        "2001:0:1700:1::5601:5601",
    ];

    /// `ip` as a URL writes it.
    fn literal(ip: &str) -> String {
        if ip.contains(':') {
            format!("https://[{ip}]/latest/meta-data")
        } else {
            format!("https://{ip}/latest/meta-data")
        }
    }

    /// Two replicas, and one listener behind every address of the network.
    async fn world() -> (TwoReplicas, Server) {
        let two = TwoReplicas::new();
        let inside = Server::start(
            two.pki.server(&[API_HOST], &[b"http/1.1"]),
            Arc::new(|_| reply(200, &[], b"inside")),
        )
        .await;
        two.net.rest(BOUND_IP, inside.addr);
        (two, inside)
    }

    async fn refused(two: &TwoReplicas, inside: &Server, call: &Value, what: &str) {
        let answer = post_clean(&two.a, "/v1/exec", call, &canary(1)).await;
        let dialed = two.net.dialed.lock().unwrap().clone();
        assert!(dialed.is_empty(), "{what}: dialled {dialed:?}, {answer}");
        assert_eq!(inside.connections(), 0, "{what}: {answer}");
        assert_eq!(answer["code"], "X_HOST_PRIVATE_ADDRESS", "{what}: {answer}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_address_inside_is_dialled_whoever_names_it() {
        let (two, inside) = world().await;
        let at = address(1, 7, 1);
        let entered = plain(&canary(1), two.now());
        let envelope = two.seal_active(&two.a, at, &entered).await.envelope;
        let mut n = 0;
        for ip in INSIDE {
            for kind in ["http", "mcp_http"] {
                // The address itself, on a row the app wrote for it.
                n += 1;
                // An org of its own each time, so that no call shares a pool with another.
                let org = address(1000 + u128::from(n), 1, 1).org;
                let mut call = exec_request(n, two.now(), org, "POST", &literal(ip));
                call["connection"]["hosts"] = json!([ip]);
                call["connection"]["kind"] = json!(kind);
                let list = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
                refused(&two, &inside, &with_body(call, list), ip).await;
                // The name the secret is sealed for.
                n += 1;
                two.net.answer(API_HOST, &[&[ip]]);
                let url = format!("https://{API_HOST}/v1");
                let mut call = managed_exec(n, two.now(), at, &envelope, "POST", &url);
                call["connection"]["kind"] = json!(kind);
                if kind == "mcp_http" {
                    call["request"]["headers"] = json!([["authorization", "Bearer bma://key"]]);
                }
                let what = format!("{kind} to a name at {ip}");
                refused(&two, &inside, &with_body(call, list), &what).await;
            }
        }
        // The same name at a public address is served.
        two.net.answer(API_HOST, &[&[BOUND_IP]]);
        let url = format!("https://{API_HOST}/v1");
        let call = managed_exec(n + 1, two.now(), at, &envelope, "GET", &url);
        let answer = post_clean(&two.a, "/v1/exec", &call, &canary(1)).await;
        assert_eq!(answer["status"], "ok", "{answer}");
        assert_eq!(inside.connections(), 1);
    }

    /// A database is dialled past the scripted network, so its names answer this machine alone.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_database_on_this_machine_is_dialled() {
        const DB: &str = "db.example.com";
        let two = TwoReplicas::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let login = json!({ "password": String::from_utf8(canary(1)).unwrap(), "user": "app" });
        let mut entered = plain(login.to_string().as_bytes(), two.now());
        entered.binding.hosts = vec![DB.into()];
        entered.binding.ports = vec![port];
        entered.binding.database = Some("app".into());
        entered.inject = Injection::SqlPassword;
        let at = address(1, 7, 1);
        let envelope = two.seal_active(&two.a, at, &entered).await.envelope;
        let mut n = 0;
        for ip in ["127.0.0.1", "::ffff:127.0.0.1"] {
            two.net.answer(DB, &[&[ip]]);
            for dialect in ["postgres", "mysql"] {
                for (path, request) in [
                    ("/v1/exec", json!({ "dialect": dialect, "sql": "SELECT 1" })),
                    ("/v1/probe/sql", json!({ "dialect": dialect })),
                ] {
                    n += 1;
                    let url = format!("https://{DB}/");
                    let mut call = managed_exec(n, two.now(), at, &envelope, "GET", &url);
                    call["connection"]["kind"] = json!("sql");
                    call["connection"]["ports"] = json!([port]);
                    call["limits"] = json!({ "deadline_ms": 2000 });
                    call["request"] = request;
                    let answer = post_clean(&two.a, path, &call, &canary(1)).await;
                    let what = format!("{path}, {dialect} at {ip}: {answer}");
                    assert_eq!(answer["code"], "X_HOST_PRIVATE_ADDRESS", "{what}");
                }
            }
        }
        let wait = std::time::Duration::from_millis(200);
        let dialled = tokio::time::timeout(wait, listener.accept()).await;
        assert!(dialled.is_err(), "the listener was dialled");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_executor_with_no_checks_reaches_every_one_of_them() {
        let (two, inside) = world().await;
        for ip in INSIDE {
            let before = inside.requests().len();
            naive::send(&two.net, "GET", &literal(ip), &canary(1), b"").await;
            assert_eq!(inside.requests().len(), before + 1, "{ip} in the URL");
            two.net.answer(API_HOST, &[&[ip]]);
            let url = format!("https://{API_HOST}/v1");
            naive::send(&two.net, "GET", &url, &canary(1), b"").await;
            assert_eq!(inside.requests().len(), before + 2, "a name at {ip}");
        }
    }
}
