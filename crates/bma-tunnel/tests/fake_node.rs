//! The client against a node written here, for what a real node does not send on demand: a newer
//! wire, junk frames, a binary frame. Plain `ws://` on loopback.

mod support;

use std::time::{Duration, Instant};

use bma_tunnel::State;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use support::{accept, connect, listen, next_json, online, until};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

const UP: Duration = Duration::from_secs(10);

#[tokio::test]
async fn a_node_on_a_newer_wire_is_closed_with_version_skew() {
    let (listener, link) = listen().await;
    let device = connect(link, "device-x");
    let mut node = accept(&listener).await;
    let hello = json!({ "type": "hello", "v": 2, "heartbeatMs": 1000, "maxFrameBytes": 262_144 });
    node.send(Message::text(hello.to_string())).await.unwrap();
    let close = loop {
        if let Message::Close(frame) = node.next().await.unwrap().unwrap() {
            break frame.unwrap();
        }
    };
    assert_eq!(close.code, CloseCode::from(4000));
    assert_eq!(close.reason.as_str(), "X_DEVICE_WIRE_VERSION");
    until(&device.handle, UP, |s| matches!(s, State::Backoff { .. })).await;
}

#[tokio::test]
async fn junk_is_dropped_and_counted_and_the_socket_lives_on() {
    let (listener, link) = listen().await;
    // Taken before the client exists: a true lower bound on when its beat clock starts.
    let sent = Instant::now();
    let device = connect(link, "device-y");
    let mut node = accept(&listener).await;
    // 5 s: the 20% the client beats ahead of the interval is 1 s, room for a slow runner.
    let hello = json!({ "type": "hello", "v": 1, "heartbeatMs": 5000, "maxFrameBytes": 100_000 });
    node.send(Message::text(hello.to_string())).await.unwrap();
    until(&device.handle, UP, online).await;

    node.send(Message::binary(vec![1, 2, 3])).await.unwrap();
    node.send(Message::text("{not json")).await.unwrap();
    node.send(Message::text(r#"{"type":"mutate"}"#))
        .await
        .unwrap();
    node.send(Message::text(
        r#"{"type":"error","code":"X_FRAME_RATE_LIMIT"}"#,
    ))
    .await
    .unwrap();
    node.send(Message::text(
        r#"{"type":"request","id":"q1","frame":{"n":1}}"#,
    ))
    .await
    .unwrap();

    // Before the answer, a beat may come: the interval is 5 s and beats start at 0.8 of it.
    let mut answer = next_json(&mut node).await;
    while answer["type"] == "beat" {
        assert!(
            sent.elapsed() >= Duration::from_millis(4000),
            "beat too early"
        );
        answer = next_json(&mut node).await;
    }
    assert_eq!(
        answer,
        json!({ "type": "response", "id": "q1", "frame": { "echo": { "n": 1 } } })
    );
    assert_eq!(device.handle.stats().dropped_in, 3);

    // The node's smaller limit is the one the client keeps.
    let big = json!({ "pad": "a".repeat(100_000) });
    assert_eq!(
        device.handle.send_frame(big),
        Err(bma_types::Code::HelperFrameTooLarge)
    );

    // Silent on our side, the client beats before the interval passes.
    let quiet = Instant::now();
    assert_eq!(next_json(&mut node).await, json!({ "type": "beat" }));
    assert!(
        quiet.elapsed() < Duration::from_millis(5_000),
        "{:?}",
        quiet.elapsed()
    );
}

#[tokio::test]
async fn stopping_closes_normally_and_never_redials() {
    let (listener, link) = listen().await;
    let device = connect(link, "device-z");
    let mut node = accept(&listener).await;
    let hello = json!({ "type": "hello", "v": 1, "heartbeatMs": 60_000, "maxFrameBytes": 262_144 });
    node.send(Message::text(hello.to_string())).await.unwrap();
    until(&device.handle, UP, online).await;
    device.handle.stop();
    let close = loop {
        if let Message::Close(frame) = node.next().await.unwrap().unwrap() {
            break frame.unwrap();
        }
    };
    assert_eq!(close.code, CloseCode::Normal);
    until(&device.handle, UP, |s| *s == State::Stopped).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err()
    );
}
