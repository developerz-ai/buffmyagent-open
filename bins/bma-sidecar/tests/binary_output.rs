//! What the built sidecar itself writes to stdout and stderr, under the subscriber `main.rs`
//! installs, while every route refuses a call: neither the bearer it was started with, nor one it
//! refused, nor anything a request carried. The log tests of the libraries install a subscriber of
//! their own, so none of them reads what the binary prints.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "../../../crates/bma-broker/tests/log_support/mod.rs"]
mod log_support;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{ITEM, TOKEN, exec_request};
use log_support::held_in;
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_bma-sidecar");
const SENT: &str = "canary-sent-in-a-request-0001";
const BEARER: &str = "canary-bearer-nobody-issued-0002";

const ROUTES: &[&str] = &[
    "/v1/exec",
    "/v1/exec/batch",
    "/v1/probe/sql",
    "/v1/classify/sql",
    "/v1/handles/read",
    "/v1/oauth/exchange",
    "/v1/oauth/refresh",
    "/v1/oauth/forget",
    "/v1/evict",
    "/v1/cancel",
    "/v1/drain",
    "/v1/vault/seal",
    "/v1/nowhere",
];

/// The sidecar as a process of its own, killed when the test ends.
struct Sidecar {
    child: Child,
    port: u16,
}

impl Drop for Sidecar {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn started() -> Sidecar {
    let (port, metrics) = (free_port(), free_port());
    let child = Command::new(BIN)
        .env_clear()
        .env("BROKER_APP_TOKEN", TOKEN)
        .env("BROKER_SCRATCH_DIR", env!("CARGO_TARGET_TMPDIR"))
        .env("PORT", port.to_string())
        .env("METRICS_PORT", metrics.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut sidecar = Sidecar { child, port };
    let until = Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < until, "it never listened");
        let ended = sidecar.child.try_wait().unwrap();
        assert!(ended.is_none(), "it ended: {ended:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    sidecar
}

/// Posts `body` to `path?note=SENT`: the status and the body of the answer.
fn post(port: u16, path: &str, bearer: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    write!(
        stream,
        "POST {path}?note={SENT} HTTP/1.1\r\nhost: sidecar\r\nauthorization: Bearer {bearer}\r\n\
         content-type: application/json\r\nx-note: {SENT}\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    let status = answer.split(' ').nth(1).unwrap().parse().unwrap();
    let body = answer.split_once("\r\n\r\n").unwrap().1;
    (status, body.to_owned())
}

/// A call the executor takes and then fails: a name that does not resolve, with a value in the
/// path, the query, a header and the body.
fn no_such_host(n: u64) -> Value {
    let mut request = exec_request(n, &format!("https://nothing.invalid/{SENT}?note={SENT}"));
    request["connection"]["hosts"] = json!(["nothing.invalid"]);
    request["request"]["method"] = json!("POST");
    request["request"]["headers"] = json!([["x-note", SENT]]);
    request["request"]["body_b64"] = json!(URL_SAFE_NO_PAD.encode(SENT));
    request
}

/// The same with a sealed item that is no such thing.
fn no_such_item(n: u64) -> Value {
    let mut request = no_such_host(n);
    let junk = URL_SAFE_NO_PAD.encode(SENT.repeat(8));
    request["connection"]["secret"] = json!({
        "reference": "bma://api-key", "item": ITEM, "fallback": [], "revoked": false,
        "expires_at": null
    });
    request["items"] = json!([{
        "item_id": ITEM, "version": 1, "vault": "managed", "ciphertext": junk, "wrap": junk,
        "signer": URL_SAFE_NO_PAD.encode([7u8; 32]), "signature": URL_SAFE_NO_PAD.encode([7u8; 64])
    }]);
    request
}

#[test]
fn the_binary_prints_nothing_of_what_it_was_given() {
    let mut sidecar = started();
    let port = sidecar.port;
    let mut answers = String::new();
    let note = json!({ "v": 1, "note": SENT, "code": SENT, "sql": SENT }).to_string();
    for route in ROUTES {
        let (status, said) = post(port, route, BEARER, &note);
        assert!(matches!(status, 401 | 404), "{route} answered {status}");
        answers.push_str(&said);
        for body in [note.as_str(), &format!("{{\"note\": \"{SENT}"), SENT] {
            let (status, said) = post(port, route, TOKEN, body);
            // The OAuth routes answer 200 with the refusal in the body.
            let refused = (400..500).contains(&status) || said.contains(r#""status":"refused""#);
            assert!(refused, "{route}: {status} {said}");
            answers.push_str(&said);
        }
    }
    for (call, code) in [(no_such_host(1), "X_HOST_"), (no_such_item(2), "X_SECRET_")] {
        let (status, said) = post(port, "/v1/exec", TOKEN, &call.to_string());
        assert_eq!(status, 200, "{said}");
        let result: Value = serde_json::from_str(&said).unwrap();
        let given = result["code"].as_str().unwrap_or_default();
        assert!(given.starts_with(code), "wanted {code}: {said}");
        answers.push_str(&said);
    }
    sidecar.child.kill().unwrap();
    let mut printed = String::new();
    let (out, err) = (sidecar.child.stdout.take(), sidecar.child.stderr.take());
    out.unwrap().read_to_string(&mut printed).unwrap();
    err.unwrap().read_to_string(&mut printed).unwrap();
    assert!(printed.contains("serving"), "{printed}");
    let hidden = [TOKEN, BEARER, SENT].map(str::as_bytes);
    let held = held_in(printed.as_bytes(), &hidden);
    assert!(held.is_empty(), "{held:?} was printed:\n{printed}");
    let held = held_in(answers.as_bytes(), &hidden);
    assert!(held.is_empty(), "{held:?} was answered:\n{answers}");
}
