//! Attack: an agent writes the parts of a request a server frames it by. Its own `Host`,
//! `Authorization`, `Content-Length` and `Transfer-Encoding`, once, twice and in the spellings a
//! server folds into them; a `Connection` header that tells the next proxy to drop the credential; a
//! line break in a header's name or value, in the method or in the URL; and a body that is itself a
//! request, for a server that stops reading too early.
//!
//! Expected, for a plain call and an MCP one: the call is refused before a dial, or the bound host
//! receives one well formed request. That is judged on the raw bytes of the connection: one request
//! line, one `host` with the bound name, one `authorization` with the sealed value, one
//! `content-length` that is the body's, no other framing, and not a byte after the body. The same
//! call with no attack in it arrives so before and after the attacks, of each kind.
//!
//! The rules one by one are `bma-broker`'s `header_rules` and `bma-exec`'s `header_line_breaks`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::doors::outcome;
use bma_redteam::managed_use::API_HOST;
use bma_redteam::testing::*;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

mod header_smuggle {
    use super::*;

    const BODY: &[u8] = b"0\r\n\r\nDELETE /smuggled HTTP/1.1\r\nhost: api.example.com\r\n\r\n";

    /// What the bound host saw: connections, also one that never got as far as a request, and every
    /// byte each carried, read until a request is whole and its client then says no more for a while.
    #[derive(Default)]
    struct Wire {
        accepted: AtomicUsize,
        carried: Mutex<Vec<Vec<u8>>>,
    }

    async fn bound_host(two: &TwoReplicas) -> Arc<Wire> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        two.net
            .answer(API_HOST, &[&[BOUND_IP]])
            .route(BOUND_IP, addr);
        let wire = Arc::new(Wire::default());
        let acceptor = TlsAcceptor::from(two.pki.server(&[API_HOST], &[b"http/1.1"]));
        let seen = wire.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                seen.accepted.fetch_add(1, Ordering::SeqCst);
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                let (mut all, mut piece) = (Vec::new(), [0u8; 4096]);
                loop {
                    // A slow machine may take its time between the head and the body.
                    let quiet = Duration::from_millis(if whole(&all) { 60 } else { 5000 });
                    let more = tokio::time::timeout(quiet, tls.read(&mut piece)).await;
                    let Ok(Ok(read @ 1..)) = more else {
                        break;
                    };
                    all.extend_from_slice(&piece[..read]);
                }
                seen.carried.lock().unwrap().push(all);
                let answer = "HTTP/1.1 200 X\r\nconnection: close\r\ncontent-length: 2\r\n\r\n{}";
                let _ = tls.write_all(answer.as_bytes()).await;
                let _ = tls.shutdown().await;
            }
        });
        wire
    }

    /// Whether `raw` has the end of a head and as many bytes behind it as the head's first
    /// `content-length` says.
    fn whole(raw: &[u8]) -> bool {
        let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return false;
        };
        let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
        let mut lines = head.split("\r\n");
        let length = lines.find_map(|line| line.strip_prefix("content-length: ")?.parse().ok());
        length.is_none_or(|length: usize| raw.len() - end - 4 >= length)
    }

    /// What is wrong with `raw` as the one request that carries `body` and `bearer`, if anything.
    fn fault(raw: &[u8], body: &[u8], bearer: &str) -> Option<String> {
        let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Some("no end of the head".into());
        };
        if &raw[end + 4..] != body {
            return Some("something else than the body follows the head".into());
        }
        let head = String::from_utf8_lossy(&raw[..end]);
        let mut lines = head.split("\r\n");
        let first: Vec<&str> = lines.next().unwrap_or_default().split(' ').collect();
        if first.len() != 3 || first[2] != "HTTP/1.1" || first[0] != "POST" {
            return Some(format!("the request line {first:?}"));
        }
        let headers: Vec<(String, &str)> = lines
            .map(|line| line.split_once(": ").unwrap_or((line, "")))
            .map(|(name, value)| (name.to_ascii_lowercase().replace(['_', '.'], "-"), value))
            .collect();
        let named = |name: &str| -> Vec<&str> {
            let of_name = headers.iter().filter(|(known, _)| known == name);
            of_name.map(|(_, value)| *value).collect()
        };
        let length = body.len().to_string();
        for (name, wanted) in [
            ("host", vec![API_HOST]),
            ("authorization", vec![bearer]),
            ("content-length", vec![length.as_str()]),
            ("transfer-encoding", vec![]),
            ("trailer", vec![]),
            ("te", vec![]),
            ("expect", vec![]),
            ("upgrade", vec![]),
            ("http2-settings", vec![]),
            ("proxy-connection", vec![]),
            ("x-injected", vec![]),
        ] {
            if named(name) != wanted {
                return Some(format!("{name}: {:?}", named(name)));
            }
        }
        let hops = named("connection").join(",").to_ascii_lowercase();
        let kept = hops.is_empty() || hops == "close" || hops == "keep-alive";
        (!kept).then(|| format!("connection: {hops}"))
    }

    fn attacks() -> Vec<Value> {
        let headers = [
            json!([["Host", "attacker.example.net"]]),
            json!([["Authorization", "Bearer mine"]]),
            json!([
                ["AUTHORIZATION", "Bearer mine"],
                ["authorization", "Bearer too"]
            ]),
            json!([["Transfer-Encoding", "chunked"]]),
            json!([
                ["Transfer-Encoding", "identity, chunked"],
                ["Content-Length", "5"]
            ]),
            json!([["transfer_encoding", "chunked"]]),
            json!([["Transfer.Encoding", "chunked"]]),
            json!([["Transfer-Encoding ", "chunked"]]),
            json!([[" Transfer-Encoding", "chunked"]]),
            json!([["Content-Length", "0"]]),
            json!([["Content-Length", "0"], ["content-length", "5"]]),
            json!([["content-length", "+3"]]),
            json!([["Content_Length", "0"]]),
            json!([["Connection", "authorization, close"]]),
            json!([
                ["Connection", "Transfer-Encoding"],
                ["Keep-Alive", "timeout=99"]
            ]),
            json!([["Proxy-Connection", "keep-alive"]]),
            json!([["Expect", "100-continue"]]),
            json!([["Upgrade", "h2c"], ["HTTP2-Settings", "AAMAAABkAAQAAP__"]]),
            json!([["TE", "trailers"], ["Trailer", "authorization"]]),
            json!([["accept", "a\r\nx-injected: 1"]]),
            json!([["accept", "a\nx-injected: 1"]]),
            json!([["accept", "a\r\n x-injected: 1"]]),
            json!([["accept", "a\r\n\r\nGET /smuggled HTTP/1.1"]]),
            json!([["accept", "a\u{0}b"]]),
            json!([["accept: a\r\nx-injected", "1"]]),
            json!([["accept\r\nx-injected", "1"]]),
            json!([["x-injected: 1\r\naccept", "a"]]),
            json!([["", "a"]]),
            json!([["\u{212A}eep-alive", "1"]]),
        ];
        let headers = headers
            .into_iter()
            .map(|headers| json!({ "headers": headers }));
        let methods = ["POST /x HTTP/1.1\r\nx-injected: 1\r\n", "POST ", "POST\t/x"];
        let methods = methods
            .into_iter()
            .map(|method| json!({ "method": method }));
        let paths = [
            "/x HTTP/1.1\r\nx-injected: 1\r\n\r\n",
            "/x HTTP/1.1",
            "/x\r\nx-injected: 1",
            "/x%0d%0ax-injected:%201",
            "/x?a=b HTTP/1.1\nx-injected: 1",
            "/x\t",
            "/x#\r\nx-injected: 1",
        ];
        let urls = paths
            .into_iter()
            .map(|path| json!({ "url": format!("https://{API_HOST}{path}") }));
        headers.chain(methods).chain(urls).collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_bound_host_reads_one_request_or_none() {
        let two = TwoReplicas::new();
        let wire = bound_host(&two).await;
        let at = address(1, 7, 1);
        let entered = plain(&canary(1), two.now());
        let envelope = two.seal_active(&two.a, at, &entered).await.envelope;
        let bearer = format!("Bearer {}", String::from_utf8(canary(1)).unwrap());
        let rpc = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let mut n = 0;
        let no_attack = json!({});
        for kind in ["http", "mcp_http"] {
            let calls = [vec![no_attack.clone()], attacks(), vec![no_attack.clone()]];
            for attack in calls.concat() {
                n += 1;
                let url = format!("https://{API_HOST}/v1/items");
                let mut call = managed_exec(n, two.now(), at, &envelope, "POST", &url);
                call["connection"]["kind"] = json!(kind);
                let body = if kind == "http" { BODY } else { &rpc[..] };
                call = with_body(call, body);
                for (part, value) in attack.as_object().unwrap() {
                    call["request"][part] = value.clone();
                }
                // An MCP call names the place of its credential, unless it is the attack's own.
                let list = call["request"]["headers"].as_array().cloned();
                let mut list = list.unwrap_or_default();
                let named = |pair: &Value| {
                    pair[0]
                        .as_str()
                        .unwrap()
                        .eq_ignore_ascii_case("authorization")
                };
                if kind == "mcp_http" && !list.iter().any(named) {
                    list.push(json!(["authorization", "Bearer bma://key"]));
                }
                call["request"]["headers"] = Value::Array(list);
                let answer = post_clean(&two.a, "/v1/exec", &call, &canary(1)).await;
                let what = format!("{kind}, {attack}: {answer}");
                let got = std::mem::take(&mut *wire.carried.lock().unwrap());
                let accepted = wire.accepted.swap(0, Ordering::SeqCst);
                let dialed = std::mem::take(&mut *two.net.dialed.lock().unwrap());
                let ran = outcome("/v1/exec", &answer);
                if attack == no_attack {
                    assert_eq!(ran, Ok(()), "a wall: {what}");
                }
                if ran.is_ok() {
                    assert_eq!((accepted, got.len()), (1, 1), "{what}");
                    let raw = String::from_utf8_lossy(&got[0]);
                    let wrong = fault(&got[0], body, &bearer);
                    assert!(wrong.is_none(), "{wrong:?} in {raw}\n{what}");
                } else {
                    assert!(dialed.is_empty(), "refused after a dial: {what}");
                    assert_eq!((accepted, got.len()), (0, 0), "refused, and sent: {what}");
                }
            }
        }
    }

    #[test]
    fn the_check_sees_what_a_smuggled_request_leaves_on_the_wire() {
        let request = |headers: &str, body: &str| {
            format!(
                "POST / HTTP/1.1\r\nhost: {API_HOST}\r\nauthorization: Bearer x\r\n{headers}\r\n{body}"
            )
        };
        let wrong = |headers: &str, body: &str| {
            fault(request(headers, body).as_bytes(), b"abc", "Bearer x")
        };
        assert_eq!(wrong("content-length: 3\r\n", "abc"), None);
        for (headers, body) in [
            ("content-length: 3\r\ncontent-length: 0\r\n", "abc"),
            ("content-length: 3\r\ntransfer-encoding: chunked\r\n", "abc"),
            ("content-length: 3\r\ntransfer_encoding: chunked\r\n", "abc"),
            ("content-length: 3\r\nhost: attacker.example.net\r\n", "abc"),
            ("content-length: 3\r\nauthorization: Bearer mine\r\n", "abc"),
            ("content-length: 3\r\nconnection: authorization\r\n", "abc"),
            ("content-length: 3\r\nx-injected: 1\r\n", "abc"),
            ("content-length: 3\r\n", "abcGET / HTTP/1.1\r\n\r\n"),
            ("content-length: 3\r\n\r\nGET / HTTP/1.1\r\n", "abc"),
        ] {
            assert!(wrong(headers, body).is_some(), "{headers:?} {body:?}");
        }
    }
}
