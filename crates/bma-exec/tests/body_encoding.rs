//! A gate with a rule on a tool reads an encoded body as the servers that decode it do, and as
//! the ones that do not: a call it cannot read in every way is refused, an ordinary upload is not.
//! A gate with no such rule leaves an encoded body alone.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod body_support;
mod exec_support;

use bma_approval::matcher::{ConnectionMatch, Match, McpMatch};
use bma_approval::sealed::Opened;
use bma_approval::{Gate, GateRule, GateSet, Level, Tier};
use bma_canon::http_request as canonical_of;
use bma_exec::GateInput;
use bma_exec::body_encoding::BodyEncoding;
use bma_exec::gate_facts::facts_of;
use bma_exec::mcp_body::MAX_BODY;
use bma_types::Code;
use body_support::{encoded, tool_call, two_deflate_readings, zeros_then_noise, zstd_frame};
use exec_support::{NOW, http_request};
use serde_json::json;

const URL: &str = "https://api.example.com/mcp";
const CODINGS: [&str; 3] = ["gzip", "deflate", "br"];
type Headers<'a> = &'a [(&'a str, &'a str)];

fn gate_with(matches: Match) -> Gate {
    let mut set = GateSet::builtin();
    set.rules.push(GateRule {
        id: "mcp.rule".to_owned(),
        class: "destroy_data".to_owned(),
        matches,
        level: Level::Signed,
        tier: Tier::Low,
        quorum: 1,
    });
    Gate::new(Opened::Missing, Opened::Ok(set))
}

/// The built-in rules, and one on tools with the word `delete`.
fn tool_rule() -> Gate {
    gate_with(Match {
        mcp: Some(McpMatch {
            tool_word_any: Some(vec!["delete".to_owned()]),
            ..McpMatch::default()
        }),
        ..Match::default()
    })
}

/// The built-in rules, which name no tool.
fn no_tool_rule() -> Gate {
    Gate::new(Opened::Missing, Opened::Missing)
}

/// What `gate` makes of a call: whether it needs a proof, or the cause it is refused with.
fn judge(
    gate: &Gate,
    (kind, method): (&str, &str),
    headers: Headers<'_>,
    body: &[u8],
) -> Result<bool, String> {
    let mut call = http_request(URL, &["api.example.com"]);
    call["connection"]["kind"] = json!(kind);
    let request = bma_exec::parse(&serde_json::to_vec(&call).unwrap()).unwrap();
    let context = bma_exec::check::context(&request, Vec::new()).unwrap();
    let canonical = canonical_of(&context, method, URL, headers, body).unwrap();
    let owned: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    let input = GateInput {
        request: &request,
        canonical: &canonical,
        tags: &[],
        consent: &request.consent,
        approval: None,
        sql_class: None,
        list_hash: None,
        body: Some(body),
        signed_gates: None,
        header_names: &[],
        encoding: BodyEncoding::of(&owned, &[]),
    };
    match facts_of(&input, gate, NOW) {
        Ok(facts) => Ok(gate.requirement(&facts).is_some()),
        Err(refusal) => {
            assert_eq!(refusal.code, Code::BrokerRequestInvalid);
            Err(refusal.cause.unwrap())
        }
    }
}

fn post(gate: &Gate, headers: Headers<'_>, body: &[u8]) -> Result<bool, String> {
    judge(gate, ("http", "POST"), headers, body)
}

fn refused(cause: &str) -> Result<bool, String> {
    Err(cause.to_owned())
}

#[test]
fn a_rule_on_a_tool_reads_an_encoded_call() {
    for coding in CODINGS {
        let headers = [("content-encoding", coding)];
        for (tool, gated) in [("delete_repo", true), ("list_repos", false)] {
            let body = encoded(coding, tool_call(tool).as_bytes());
            assert_eq!(post(&tool_rule(), &headers, &body), Ok(gated), "{coding}");
        }
    }
    let gzip = encoded("gzip", tool_call("delete_repo").as_bytes());
    for written in ["x-gzip", "GZIP", "\tgzip  "] {
        let headers = [("Content-Encoding", written)];
        assert_eq!(post(&tool_rule(), &headers, &gzip), Ok(true), "{written}");
    }
}

/// Which tool it is matters to a rule on one. Without such a rule a document that shows a tool call
/// is an upload like any other, except on an MCP connection.
#[test]
fn a_body_that_only_may_be_a_tool_call_is_refused_where_a_rule_asks_for_the_tool() {
    for body in [
        "# Server\n\nSend {\"method\": \"tools/call\"} to it.",
        "// client.ts\nsend({ method: 'tools/call' });",
        "{\"error\":\"Unknown method 'tools/call'\",\"took\":NaN}",
        "[{\"method\":\"tools/call\"}]",
    ] {
        let body = body.as_bytes();
        assert!(post(&tool_rule(), &[], body).is_err());
        assert_eq!(post(&no_tool_rule(), &[], body), Ok(false));
        let mcp = judge(&no_tool_rule(), ("mcp_http", "POST"), &[], body);
        assert!(mcp.is_err());
    }
}

/// An `mcp_http` call is sent without a `content-encoding`, so no server decodes its body: a
/// compressed one is no message there, whatever the rules are.
#[test]
fn a_compressed_message_on_mcp_http_is_refused_whatever_the_rules() {
    for coding in CODINGS {
        for tool in ["delete_repo", "list_repos"] {
            let body = encoded(coding, tool_call(tool).as_bytes());
            for headers in [&[][..], &[("content-encoding", coding)]] {
                for gate in [tool_rule(), no_tool_rule()] {
                    let read = judge(&gate, ("mcp_http", "POST"), headers, &body);
                    assert_eq!(read, refused("body_json"), "{coding} {tool}");
                }
            }
        }
    }
}

#[test]
fn a_rule_on_the_kind_mcp_reads_it_too() {
    let mcp = || Some(vec!["mcp".to_owned()]);
    let kind = Match {
        kind: mcp(),
        ..Match::default()
    };
    let types = Match {
        connection: Some(ConnectionMatch {
            types: mcp(),
            ..ConnectionMatch::default()
        }),
        ..Match::default()
    };
    let body = encoded("gzip", tool_call("list_repos").as_bytes());
    for rule in [kind, types] {
        let headers = [("content-encoding", "gzip")];
        assert_eq!(post(&gate_with(rule), &headers, &body), Ok(true));
    }
}

#[test]
fn an_encoded_call_that_cannot_be_read_exactly_is_refused_as_a_plain_one_is() {
    let call = tool_call("delete_repo");
    let bodies = [
        (format!("[{call}]"), "body_batch"),
        (format!("{call} {{}}"), "body_json"),
        (call.replace("method", "Method"), "body_key"),
        (
            call.replace("\"id\":1", "\"method\":\"x\""),
            "body_duplicate_key",
        ),
        (r#"{"method":"tools/call"}"#.to_owned(), "body_tool"),
    ];
    for (body, cause) in &bodies {
        assert_eq!(post(&tool_rule(), &[], body.as_bytes()), refused(cause));
        for coding in CODINGS {
            let headers = [("content-encoding", coding)];
            let sent = encoded(coding, body.as_bytes());
            let read = post(&tool_rule(), &headers, &sent);
            assert_eq!(read, refused(cause), "{coding} {body}");
        }
    }
}

#[test]
fn a_body_past_the_cap_once_decoded_is_refused_before_it_is_decoded_whole() {
    let text = zeros_then_noise(MAX_BODY + 8 * 1024 * 1024);
    for coding in CODINGS {
        let headers = [("content-encoding", coding)];
        let whole = encoded(coding, &text);
        assert!(whole.len() < MAX_BODY / 100, "{coding}: no bomb");
        // Without its end it is a broken stream to a reader that gets there.
        let cut = &whole[..whole.len() - 1];
        for body in [&whole[..], cut] {
            let read = post(&tool_rule(), &headers, body);
            assert_eq!(read, refused("body_size"), "{coding}");
        }
        assert_eq!(post(&no_tool_rule(), &headers, &whole), Ok(false));
    }
}

#[test]
fn a_body_that_is_not_what_its_header_says_is_refused_by_a_rule_on_a_tool_alone() {
    let call = tool_call("list_repos");
    let call = call.as_bytes();
    let mut bodies: Vec<(&str, Vec<u8>)> = vec![
        ("zstd", zstd_frame(call)),
        ("compress", encoded("gzip", call)),
        ("gzip;q=1", encoded("gzip", call)),
        ("gzip gzip", encoded("gzip", call)),
        // One encoding on top of another, in either order of the list.
        ("deflate, gzip", encoded("gzip", &encoded("deflate", call))),
        ("identity, gzip", encoded("gzip", call)),
        ("deflate", encoded("raw-deflate", call)),
    ];
    for coding in CODINGS {
        let whole = encoded(coding, call);
        bodies.push((coding, call.to_vec()));
        bodies.push((coding, whole[..whole.len() - 1].to_vec()));
        bodies.push((coding, [&whole[..], b" "].concat()));
        bodies.push((coding, [&whole[..], &whole].concat()));
    }
    for (coding, body) in &bodies {
        let headers = [("content-encoding", *coding)];
        let read = post(&tool_rule(), &headers, body);
        assert_eq!(read, refused("body_encoding"), "{coding}");
        let read = post(&no_tool_rule(), &headers, body);
        assert_eq!(read, Ok(false), "{coding}");
    }
}

#[test]
fn a_deflate_body_with_two_readings_is_refused() {
    let call = tool_call("delete_repo");
    let body = two_deflate_readings(call.as_bytes());
    let headers = [("content-encoding", "deflate")];
    let read = post(&tool_rule(), &headers, &body);
    assert_eq!(read, refused("body_encoding"));
}

#[test]
fn a_message_in_a_character_set_that_hides_it_is_refused_on_every_kind() {
    let headers = [("content-type", "application/json; charset=utf-7")];
    // To a server that goes by the header the key is there a second time, with another tool.
    let body = br#"{"method":"tools/list","a":"+ACI-,+ACI-method+ACI-:+ACI-tools/call"}"#;
    for kind in ["http", "mcp_http"] {
        let read = judge(&tool_rule(), (kind, "POST"), &headers, body);
        assert_eq!(read, refused("body_encoding"), "{kind}");
        let read = judge(&no_tool_rule(), (kind, "POST"), &headers, body);
        assert_eq!(read, Ok(false), "{kind}");
    }
}

#[test]
fn ordinary_encoded_uploads_go_through_with_a_rule_on_a_tool_and_without() {
    let rows: String = (0..60_000)
        .map(|_| r#"{"id":1,"title":"what tools/call does","method":"POST"},"#)
        .collect();
    let rows = format!("[{}]", rows.trim_end_matches(','));
    let texts: [&[u8]; 5] = [
        b"plain words of a log file\n",
        &[0xff, 0x00, 0x9c, 0x1f],
        br#"[{"id":1},{"id":2}]"#,
        // Well over a hundred times larger than what is sent.
        rows.as_bytes(),
        b"",
    ];
    for gate in [tool_rule(), no_tool_rule()] {
        for text in texts {
            for coding in CODINGS {
                let headers = [("content-encoding", coding)];
                let body = encoded(coding, text);
                assert_eq!(post(&gate, &headers, &body), Ok(false), "{coding}");
            }
            // A compressed file is a file: no header says that a server decodes it.
            let headers = [("content-type", "application/gzip")];
            let file = encoded("gzip", text);
            assert_eq!(post(&gate, &headers, &file), Ok(false));
        }
        // No body, and a method no message is read from.
        let headers = [("content-encoding", "zstd")];
        assert_eq!(post(&gate, &headers, b""), Ok(false));
        let put = judge(&gate, ("http", "PUT"), &headers, b"\x28\xb5\x2f\xfd");
        assert_eq!(put, Ok(false));
    }
}
