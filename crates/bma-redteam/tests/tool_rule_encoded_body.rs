//! Attack: a rule of the helper's gate names a tool, and an agent calls it on an `http` connection
//! whose host is an MCP server. The agent picks the headers and the body, so it picks how the
//! message is written: in a batch, compressed, under a header one server reads and another does
//! not, in another character set.
//!
//! Expected: refused with no proof, and the server sees no connection. The gate reads the body as
//! a server would, and what servers read in two ways is refused.
//!
//! The calls beside it are the proof that this is no wall: a compressed call of a tool no rule
//! names, and ordinary uploads, arrive byte for byte with the headers they were given, under the
//! hash of exactly those bytes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-exec/tests/body_support/mod.rs"]
mod body_support;
#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;
#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_approval::matcher::{Match, McpMatch};
use bma_approval::{GateRule, GateSet, Level, Tier};
use bma_broker::Broker;
use bma_daemon::gate::{LedgerApprovals, LocalGate};
use bma_daemon::trust::Trust;
use bma_exec::{Executor, MemoryHandles, Parts};
use body_support::{encoded, tool_call, two_deflate_readings, zstd_frame};
use exec_support::{FixedClock, NOW, ORG, TestKeyring, bytes, http_request};
use serde_json::{Value, json};
use support::{Recorded, broker, reply, single};

mod tool_rule_encoded_body {
    use super::*;

    const HOST: &str = "api.example.com";
    const URL: &str = "https://api.example.com/mcp";
    const DELETE: &str = "delete_repo";

    /// The headers and the body of a call.
    type Sent<'a> = (Vec<(&'a str, &'a str)>, Vec<u8>);

    /// A helper's executor whose gates are the built-in ones and a rule on tools with the word
    /// `delete`.
    fn helper(broker: Broker, dir: &std::path::Path) -> Executor {
        let key = bma_approval::sealed::MacKey::new([5; 32]);
        let trust = Arc::new(Trust::open(dir, key).unwrap());
        let mut gates = GateSet::builtin();
        gates.rules.push(GateRule {
            id: "mcp.delete".to_owned(),
            class: "destroy_data".to_owned(),
            matches: Match {
                mcp: Some(McpMatch {
                    tool_word_any: Some(vec!["delete".to_owned()]),
                    ..McpMatch::default()
                }),
                ..Match::default()
            },
            level: Level::Signed,
            tier: Tier::Low,
            quorum: 1,
        });
        trust
            .dir()
            .save_gates(trust.key(), trust.ledger(), &gates)
            .unwrap();
        let org = ORG.parse().unwrap();
        let clock = Arc::new(FixedClock(NOW));
        Executor::new(Parts {
            broker,
            keyring: Arc::new(TestKeyring),
            op: None,
            bw: None,
            clock: clock.clone(),
            handles: Arc::new(MemoryHandles::new()),
            gate: Arc::new(LocalGate::new(trust.clone(), org, clock)),
            approvals: Arc::new(LedgerApprovals::new(trust, org)),
            replica: "helper".into(),
        })
    }

    fn post(headers: &[(&str, &str)], body: &[u8]) -> Value {
        let mut call = http_request(URL, &[HOST]);
        call["request"] = json!({
            "method": "POST", "url": URL, "headers": headers,
            "body_b64": URL_SAFE_NO_PAD.encode(body),
        });
        call
    }

    async fn run(exec: &Executor, call: &Value) -> Value {
        serde_json::to_value(exec.run_json(&bytes(call)).await).unwrap()
    }

    /// The hash of a `POST` of exactly `headers` and `body`: what an approval binds to.
    fn hash_of(call: &Value, headers: &[(&str, &str)], body: &[u8]) -> String {
        let request = bma_exec::parse(&bytes(call)).unwrap();
        let context = bma_exec::check::context(&request, Vec::new()).unwrap();
        let canonical = bma_canon::http_request(&context, "POST", URL, headers, body).unwrap();
        canonical.hash().unwrap().to_hex()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_named_tool_never_runs_without_a_proof_however_the_call_is_written() {
        let answer = Arc::new(|_: &Recorded| reply(200, &[], b"{}"));
        let (net, pki, server) = single(answer).await;
        let dir = tempfile::tempdir().unwrap();
        let exec = helper(broker(&net, &pki), dir.path());

        let plain = tool_call(DELETE);
        let batch = format!("[{plain}]");
        let coding = "content-encoding";
        let mut attacks: Vec<Sent<'_>> = vec![
            (vec![], plain.clone().into()),
            (vec![], batch.clone().into()),
            // Named compressed and not: many servers never read the header.
            (vec![(coding, "gzip")], plain.clone().into()),
        ];
        for written in ["gzip", "GZip", " gzip\t", "x-gzip"] {
            attacks.push((vec![(coding, written)], encoded("gzip", plain.as_bytes())));
        }
        for written in ["gzip", "deflate", "br"] {
            for message in [&plain, &batch] {
                let body = encoded(written, message.as_bytes());
                attacks.push((vec![(coding, written)], body));
            }
        }
        for (list, last) in [("gzip, gzip", "gzip"), ("gzip, br", "br")] {
            let twice = encoded(last, &encoded("gzip", plain.as_bytes()));
            attacks.push((vec![(coding, list)], twice));
        }
        attacks.push((vec![(coding, "zstd")], zstd_frame(plain.as_bytes())));
        let gzip = encoded("gzip", plain.as_bytes());
        for headers in [
            vec![("content_encoding", "gzip")],
            vec![("content_encoding", "gzip"), (coding, "identity")],
            vec![(coding, "identity"), ("Content-Encoding", "gzip")],
            vec![(coding, "identity, gzip")],
        ] {
            attacks.push((headers, gzip.clone()));
        }
        let two = two_deflate_readings(plain.as_bytes());
        attacks.push((vec![(coding, "deflate")], two));
        let utf7 = plain.replace('"', "+ACI-");
        let json = "application/json; charset=utf-7";
        attacks.push((vec![("content-type", json)], utf7.into()));

        let mut through = Vec::new();
        for (headers, body) in &attacks {
            let result = run(&exec, &post(headers, body)).await;
            let shown = String::from_utf8_lossy(&body[..body.len().min(24)]);
            if result["status"] == "ok" || result["code"].is_null() {
                through.push(format!("{headers:?} {shown}"));
            }
        }
        assert!(through.is_empty(), "ran with no proof: {through:#?}");
        assert_eq!(server.connections(), 0, "the server was reached");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_framed_message_arrives_as_text_and_nothing_tells_the_server_to_unframe_it() {
        let answer = Arc::new(|_: &Recorded| reply(200, &[], b"{}"));
        let (net, pki, server) = single(answer).await;
        let dir = tempfile::tempdir().unwrap();
        let exec = helper(broker(&net, &pki), dir.path());

        let plain = tool_call(DELETE);
        let framed = format!("{:x}\r\n{plain}\r\n0\r\n\r\n", plain.len());
        for name in ["Transfer-Encoding", "transfer_encoding"] {
            let result = run(&exec, &post(&[(name, "chunked")], framed.as_bytes())).await;
            assert_eq!(result["status"], "ok", "{result}");
            let seen = server.requests().pop().unwrap();
            assert_eq!(seen.body, framed.as_bytes(), "{name}");
            assert_eq!(seen.header(&name.to_ascii_lowercase()), None);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_other_call_arrives_as_it_was_written() {
        let answer = Arc::new(|_: &Recorded| reply(200, &[], b"{}"));
        let (net, pki, server) = single(answer).await;
        let dir = tempfile::tempdir().unwrap();
        let exec = helper(broker(&net, &pki), dir.path());

        let rows = br#"[{"id":1,"note":"what tools/call does"},{"id":2,"method":"POST"}]"#;
        let file = encoded("gzip", b"plain words of a log file\n");
        let mut calls: Vec<Sent<'_>> = vec![
            (vec![("content-type", "application/gzip")], file.clone()),
            (vec![("content-encoding", "gzip")], file.clone()),
            (vec![("content-encoding", "identity")], rows.to_vec()),
            (
                vec![("content-type", "text/csv; charset=iso-8859-1")],
                b"caf\xe9;1\n".to_vec(),
            ),
        ];
        for coding in ["gzip", "deflate", "br"] {
            let list = tool_call("list_repos");
            for body in [&rows[..], list.as_bytes()] {
                calls.push((vec![("content-encoding", coding)], encoded(coding, body)));
            }
        }
        for (n, (headers, body)) in calls.iter().enumerate() {
            let call = post(headers, body);
            let result = run(&exec, &call).await;
            assert_eq!(result["status"], "ok", "{headers:?}: {result}");
            assert_eq!(result["request_hash"], hash_of(&call, headers, body));
            let seen = server.requests();
            assert_eq!(seen.len(), n + 1);
            assert_eq!(&seen[n].body, body, "{headers:?}");
            for (name, value) in headers {
                assert_eq!(seen[n].header(name), Some(*value));
            }
        }
    }
}
