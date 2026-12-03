//! The stdio shim's output carries protocol lines only, even with every log at `TRACE`: logs go
//! to the subscriber's writer (stderr in the binary), never to the protocol output. Its own test
//! binary, so no other test's subscriber shares its callsites. And an answer is one line even when
//! the hub pretty-prints it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::{Arc, Mutex};

use bma_shim::{Fixed, Forwarder, Token, serve};
use serde_json::Value;
use support::FakeApp;
use support::io::{Sink, run};

/// Logs at TRACE go to the subscriber's writer; the protocol output holds JSON-RPC lines only.
#[tokio::test]
async fn the_output_carries_protocol_lines_only_even_at_trace() {
    let logs = Sink::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || LogWriter(writer.0.clone()))
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    let fake = FakeApp::start().await;
    fake.accept("agent-token-five");
    let token = Token::new("agent-token-five".to_owned());
    let forwarder = Arc::new(Forwarder::new(
        fake.app(),
        Arc::new(Fixed::new(Some(token))),
    ));
    let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\
                 {\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n\
                 {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n";
    let sink = Sink::default();
    serve(input.as_bytes(), sink.clone(), forwarder)
        .await
        .unwrap();
    let output = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = output.lines().collect();
    assert_eq!(lines.len(), 2);
    for line in &lines {
        let message: Value = serde_json::from_str(line).unwrap();
        assert_eq!(message["jsonrpc"], "2.0");
    }
    let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        logged.contains("dialed"),
        "TRACE logs went to the log writer: {logged}"
    );
    assert!(!logged.contains("agent-token-five"));
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_pretty_printed_answer_is_still_one_line() {
    let fake = FakeApp::start().await;
    fake.accept("agent-token-six");
    fake.state.lock().unwrap().pretty = true;
    let token = Token::new("agent-token-six".to_owned());
    let forwarder = Arc::new(Forwarder::new(
        fake.app(),
        Arc::new(Fixed::new(Some(token))),
    ));
    let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n\
                 {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n";
    let (_, lines) = run(&forwarder, input).await;
    assert_eq!(lines.len(), 2, "{lines:?}");
    for line in &lines {
        let answer: Value = serde_json::from_str(line).unwrap();
        assert_eq!(answer["result"]["tools"].as_array().unwrap().len(), 6);
    }
}
