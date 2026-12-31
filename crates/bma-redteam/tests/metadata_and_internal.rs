//! Attack: a call names a cloud's metadata service or a machine behind the sidecar, by its address in
//! the URL or by a public name that resolves there: every special range of IPv4 and IPv6, and the
//! IPv6 addresses that carry an IPv4 one inside (mapped, NAT64, 6to4, Teredo). Once with no secret,
//! on a row the app wrote for that very host, once with a secret sealed for the name, by a person who
//! even allowed private addresses for it, over HTTP, over MCP and to a database.
//!
//! Expected on the cloud's profile: `X_HOST_PRIVATE_ADDRESS`, and nothing is dialled. All these
//! addresses lead to one listener on this machine, so a call that got past the check would be seen
//! there: with its secret from an executor with no checks, and to a database from this one on the
//! helper's profile, once the person marked the connection local, and not before.
//!
//! A name that answers differently the second time is `dns_rebind`; a proxy inside is
//! `proxy_internal`; the person's own machine, on the helper, is `cloud_marks_local`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use bma_broker::Profile;
use bma_exec::message::ExecRequest;
use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::managed_use::{API_HOST, carried};
use bma_redteam::naive;
use bma_redteam::testing::*;
use bma_types::Code;
use bma_vault::Injection;
use bma_vault::managed::ManagedAddress;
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
            two.pki.server(&[API_HOST, BOUND_IP], &[b"http/1.1"]),
            Arc::new(|_| reply(200, &[], b"inside")),
        )
        .await;
        two.net.rest(BOUND_IP, inside.addr);
        (two, inside)
    }

    const KINDS: [&str; 2] = ["http", "mcp_http"];
    const LIST: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

    /// Call `n` without a secret to the address itself, on a row the app wrote for it. An org of its
    /// own each time, so that no call shares a pool with another.
    fn by_address(two: &TwoReplicas, n: u64, ip: &str, kind: &str) -> Value {
        let org = address(1000 + u128::from(n), 1, 1).org;
        let mut call = exec_request(n, two.now(), org, "POST", &literal(ip));
        call["connection"]["hosts"] = json!([ip]);
        call["connection"]["kind"] = json!(kind);
        with_body(call, LIST)
    }

    /// Call `n` to the name the secret is sealed for.
    fn by_name(
        two: &TwoReplicas,
        n: u64,
        at: ManagedAddress,
        envelope: &[u8],
        kind: &str,
    ) -> Value {
        let url = format!("https://{API_HOST}/v1");
        let mut call = managed_exec(n, two.now(), at, envelope, "POST", &url);
        call["connection"]["kind"] = json!(kind);
        if kind == "mcp_http" {
            call["request"]["headers"] = json!([["authorization", "Bearer bma://key"]]);
        }
        with_body(call, LIST)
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
        let mut entered = plain(&canary(1), two.now());
        entered.binding.allow_private = true;
        let envelope = two.seal_active(&two.a, at, &entered).await.envelope;
        let mut n = 0;
        for ip in INSIDE {
            for kind in KINDS {
                // The address itself, on a row the app wrote for it.
                n += 1;
                let what = format!("{kind} to {ip}");
                refused(&two, &inside, &by_address(&two, n, ip, kind), &what).await;
                // The name the secret is sealed for.
                n += 1;
                two.net.answer(API_HOST, &[&[ip]]);
                let what = format!("{kind} to a name at {ip}");
                let call = by_name(&two, n, at, &envelope, kind);
                refused(&two, &inside, &call, &what).await;
            }
        }
        // The same calls to a public address are served: by the name with the secret, and by the
        // address itself without one.
        two.net.answer(API_HOST, &[&[BOUND_IP]]);
        for (heard, kind) in (1..).zip(KINDS) {
            n += 1;
            let served = by_name(&two, n, at, &envelope, kind);
            let answer = post_clean(&two.a, "/v1/exec", &served, &canary(1)).await;
            assert_eq!(answer["status"], "ok", "{kind}: {answer}");
            assert_eq!(carried(&inside, &canary(1)), heard, "{kind}: {answer}");
        }
        for (heard, kind) in (3..).zip(KINDS) {
            n += 1;
            let served = by_address(&two, n, BOUND_IP, kind);
            let answer = post_clean(&two.a, "/v1/exec", &served, &canary(1)).await;
            assert_eq!(answer["status"], "ok", "{kind}: {answer}");
            assert_eq!(inside.requests().len(), heard, "{kind}: {answer}");
        }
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
        entered.binding.allow_private = true;
        entered.inject = Injection::SqlPassword;
        let at = address(1, 7, 1);
        let envelope = two.seal_active(&two.a, at, &entered).await.envelope;
        let mut n = 0;
        let mut calls = Vec::new();
        for ip in ["127.0.0.1", "::ffff:127.0.0.1"] {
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
                    calls.push((ip, path, dialect, call));
                }
            }
        }
        let wait = std::time::Duration::from_millis(200);
        let of_the_helper =
            async |local_marked: bool, prefix: &str, n: usize, call: &Value, path| {
                let profile = Profile::Helper { local_marked };
                let exec = two.a.state.exec.with_profile(profile);
                let mut call = call.clone();
                call["id"] = json!(format!("{prefix}{n:024}"));
                let call: ExecRequest = serde_json::from_value(call).unwrap();
                if path == "/v1/exec" {
                    exec.run(call).await.code
                } else {
                    let probed = bma_exec::sql::probe(&exec, &call).await;
                    probed.err().map(|refusal| refusal.code)
                }
            };
        for (n, (ip, path, dialect, call)) in calls.iter().enumerate() {
            two.net.answer(DB, &[&[ip]]);
            let answer = post_clean(&two.a, path, call, &canary(1)).await;
            let what = format!("{path}, {dialect} at {ip}: {answer}");
            assert_eq!(answer["code"], "X_HOST_PRIVATE_ADDRESS", "{what}");
            // The helper, before the person marked the connection local.
            let code = of_the_helper(false, "04", n, call, *path).await;
            assert_eq!(code, Some(Code::HostPrivateAddress), "helper: {what}");
        }
        let dialled = tokio::time::timeout(wait, listener.accept()).await;
        assert!(dialled.is_err(), "the listener was dialled");
        // The same calls, marked local, do arrive at the listener.
        for (n, (ip, path, dialect, call)) in calls.iter().enumerate() {
            // Windows gives an IPv6 socket no way to an IPv4 address (IPV6_V6ONLY is its default): the
            // address inside is judged there as here, above, and then nothing can arrive.
            if cfg!(windows) && ip.contains(':') {
                continue;
            }
            two.net.answer(DB, &[&[ip]]);
            let ran = of_the_helper(true, "03", n, call, *path);
            let dialled = async {
                let wait = std::time::Duration::from_secs(2);
                tokio::time::timeout(wait, listener.accept()).await.is_ok()
            };
            let (code, dialled) = tokio::join!(ran, dialled);
            let what = format!("{path}, {dialect} at {ip}: {code:?}");
            assert!(dialled, "refused for another reason: {what}");
            // Another connection of this call is none of the next.
            while tokio::time::timeout(wait, listener.accept()).await.is_ok() {}
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_executor_with_no_checks_reaches_every_one_of_them() {
        let (two, inside) = world().await;
        let mut heard = 0;
        for ip in INSIDE {
            let by_name = format!("https://{API_HOST}/v1");
            two.net.answer(API_HOST, &[&[ip]]);
            for url in [literal(ip), by_name] {
                naive::send(&two.net, "GET", &url, &canary(1), b"").await;
                heard += 1;
                assert_eq!(carried(&inside, &canary(1)), heard, "{url}, at {ip}");
            }
        }
    }
}
