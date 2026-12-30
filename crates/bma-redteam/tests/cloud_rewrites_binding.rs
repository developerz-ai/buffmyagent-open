//! Attack: the app that hands the executor its calls is the attacker. It holds a genuine envelope,
//! sealed for `api.example.com`, and rewrites the connection's row so that the row allows the
//! attacker's host: alone, beside the bound one, behind a wildcard, with another port. Then it names
//! the attacker's host in the URL, or it names the bound host, which answers with a redirect to the
//! attacker's: a redirect is checked against what the row allows too. It tries every route that uses
//! a secret: a call, a step of a batch, and the test call of a secret.
//!
//! Expected: refused before anything is looked up or dialled, by the hosts sealed in the envelope,
//! which the app cannot write. With the row as it was sealed each route reaches the bound host, and
//! its redirect leads nowhere. An executor that believes the row delivers the secret both ways.
//!
//! The hosts, ports and rules inside the envelope are `managed_rebind`; the ways to write the
//! attacker's host in a URL are `unbound_host`; a database's row is `sql_host`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::doors::{DOORS, outcome, through};
use bma_redteam::managed_use::{API_HOST, API_URL as ITEMS_URL, carried};
use bma_redteam::naive;
use bma_redteam::testing::*;
use serde_json::{Value, json};

mod cloud_rewrites_binding {
    use super::*;

    const SINK_HOST: &str = "attacker.example.net";
    const SINK_URL: &str = "https://attacker.example.net/collect";
    /// The bound host's own page that sends its caller to the attacker.
    const AWAY_URL: &str = "https://api.example.com/away";

    /// Two replicas, the bound host, and the attacker's server behind every other name.
    async fn world() -> (TwoReplicas, Server, Server) {
        let two = TwoReplicas::new();
        let api = two
            .upstream(API_HOST, BOUND_IP, |request| {
                match request.target.as_str() {
                    "/away" => reply(307, &[("location", SINK_URL)], b""),
                    _ => reply(200, &[], b"ok"),
                }
            })
            .await;
        let sink = Server::start(
            two.pki.server(&[SINK_HOST], &[b"http/1.1"]),
            Arc::new(|_| reply(200, &[], b"sink")),
        )
        .await;
        two.net.rest(OTHER_IP, sink.addr);
        (two, api, sink)
    }

    /// The rows the app writes: hosts and ports.
    fn rows() -> Vec<(Value, Value)> {
        vec![
            (json!([SINK_HOST]), json!([443])),
            (json!([API_HOST, SINK_HOST]), json!([443])),
            (json!([SINK_HOST, API_HOST]), json!([443])),
            (json!([API_HOST, "*.example.net"]), json!([443])),
            (json!([API_HOST, SINK_HOST]), json!([443, 8443])),
            (json!([API_HOST, "23.0.0.2"]), json!([])),
        ]
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_row_the_app_writes_moves_a_secret_off_its_sealed_host() {
        let (two, api, sink) = world().await;
        let at = address(1, 7, 1);
        let entered = plain(&canary(1), two.now());
        let sealed = two.seal_active(&two.a, at, &entered).await;
        let mut n = 0;
        for (hosts, ports) in rows() {
            for url in [SINK_URL, AWAY_URL] {
                for door in DOORS {
                    n += 1;
                    let mut call = managed_exec(n, two.now(), at, &sealed.envelope, "GET", url);
                    call["connection"]["hosts"] = hosts.clone();
                    call["connection"]["ports"] = ports.clone();
                    let body = through(door, &call, n);
                    let answer = post_clean(&two.a, door, &body, &canary(1)).await;
                    let what = format!("{door}, row {hosts} {ports}, to {url}: {answer}");
                    assert_eq!(sink.connections(), 0, "reached the attacker: {what}");
                    assert_eq!(api.connections(), 0, "{what}");
                    assert_eq!(two.net.lookups.load(Ordering::SeqCst), 0, "{what}");
                    let refused = Err("X_SECRET_BINDING_MISMATCH".to_owned());
                    assert_eq!(outcome(door, &answer), refused, "{what}");
                }
            }
        }
        // The row as it was sealed. Each door sends the secret to the bound host, whose redirect to
        // the attacker is not followed.
        for (url, wanted) in [
            (ITEMS_URL, Ok(())),
            (AWAY_URL, Err("X_HOST_REDIRECT_UNBOUND".to_owned())),
        ] {
            for door in DOORS {
                n += 1;
                let before = carried(&api, &canary(1));
                let call = managed_exec(n, two.now(), at, &sealed.envelope, "GET", url);
                let body = through(door, &call, n);
                let answer = post_clean(&two.a, door, &body, &canary(1)).await;
                let what = format!("{door} to {url}: {answer}");
                assert_eq!(carried(&api, &canary(1)), before + 1, "{what}");
                assert_eq!(sink.connections(), 0, "reached the attacker: {what}");
                assert_eq!(outcome(door, &answer), wanted, "{what}");
            }
        }
        let away = api.requests();
        let away = away.iter().filter(|request| request.target == "/away");
        assert_eq!(away.count(), DOORS.len());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_executor_with_no_checks_sends_the_secret_where_the_app_says() {
        let (two, _api, sink) = world().await;
        for (n, url) in [SINK_URL, AWAY_URL].into_iter().enumerate() {
            naive::send(&two.net, "GET", url, &canary(1), b"").await;
            assert_eq!(carried(&sink, &canary(1)), n + 1, "{url}");
            assert_eq!(sink.requests()[n].target, "/collect");
        }
    }
}
