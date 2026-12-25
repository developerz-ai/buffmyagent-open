//! The framework's published wire fixtures (`@ultimat3/realtime/wire/device-v1.json`, copied into
//! `fixtures/`) through this crate's decoders: a valid frame is read, a refused one is dropped.
//! `conformance.rs` checks the copy still equals the file in the pinned package.

use bma_tunnel::wire::{
    DeviceFrame, MAX_FRAME_BYTES, NodeFrame, ReconnectReason, WIRE_VERSION, decode_device_frame,
    decode_node_frame, is_id,
};
use proptest::prelude::*;
use serde_json::{Value, json};

#[test]
fn every_published_fixture_is_read_or_refused_as_the_framework_does() {
    let file: Value = serde_json::from_str(include_str!("fixtures/device-v1.json")).unwrap();
    assert_eq!(file["version"], json!(WIRE_VERSION));
    assert_eq!(file["maxFrameBytes"], json!(MAX_FRAME_BYTES));
    let list = file["fixtures"].as_array().unwrap();
    // The read is not empty, and both outcomes and both directions are in it.
    assert!(list.len() >= 20);
    let mut seen = [0usize; 4];
    for fixture in list {
        let text = fixture["text"].as_str().unwrap();
        let valid = fixture["valid"].as_bool().unwrap();
        let name = fixture["name"].as_str().unwrap();
        let read = match fixture["direction"].as_str().unwrap() {
            "node-to-device" => decode_node_frame(text).is_some(),
            "device-to-node" => decode_device_frame(text).is_some(),
            other => panic!("unknown direction {other}"),
        };
        assert_eq!(read, valid, "{name}");
        seen[usize::from(valid) + 2 * usize::from(fixture["direction"] == "device-to-node")] += 1;
    }
    assert!(seen.iter().all(|count| *count > 0), "{seen:?}");
}

#[test]
fn device_frames_encode_to_what_the_node_reads_back() {
    for frame in [
        DeviceFrame::Beat,
        DeviceFrame::Frame {
            frame: json!({ "temp": 21 }),
        },
        DeviceFrame::Frame { frame: Value::Null },
        DeviceFrame::Response {
            id: "r_1-A".into(),
            frame: json!({ "ok": true }),
        },
    ] {
        assert_eq!(decode_device_frame(&frame.encode()), Some(frame));
    }
}

/// Found by the `device_frame` fuzz target: serde_json's default float parser is off by one unit
/// in the last place on long decimals, so a frame re-encoded by the helper changed a number.
#[test]
fn a_long_decimal_survives_decode_and_encode_exactly() {
    let crash = include_str!("../../../fuzz/corpus/device_frame/regression-float-roundtrip");
    let frame = decode_device_frame(crash).unwrap();
    assert_eq!(decode_device_frame(&frame.encode()), Some(frame));
}

#[test]
fn node_frames_decode_to_their_fields() {
    // A hello names its wire version: one without `v` is refused (framework 32.0.0).
    assert_eq!(
        decode_node_frame(r#"{"type":"hello","heartbeatMs":10000,"maxFrameBytes":262144}"#),
        None
    );
    assert_eq!(
        decode_node_frame(r#"{"type":"hello","v":1.0,"heartbeatMs":1500.5,"maxFrameBytes":9}"#),
        Some(NodeFrame::Hello {
            v: 1,
            heartbeat_ms: 1501,
            max_frame_bytes: 9
        })
    );
    assert_eq!(
        decode_node_frame(r#"{"type":"request","id":"q-7","frame":{"cmd":"status"}}"#),
        Some(NodeFrame::Request {
            id: "q-7".into(),
            frame: json!({ "cmd": "status" })
        })
    );
    assert_eq!(
        decode_node_frame(r#"{"type":"reconnect","v":3,"afterMs":2500,"reason":"overload"}"#),
        Some(NodeFrame::Reconnect {
            v: 3,
            after_ms: 2500,
            reason: ReconnectReason::Overload
        })
    );
    assert_eq!(
        decode_node_frame(r#"{"type":"error","code":"X_FRAME_RATE_LIMIT"}"#),
        Some(NodeFrame::Error {
            code: "X_FRAME_RATE_LIMIT".into()
        })
    );
}

#[test]
fn frames_the_fixtures_do_not_name_are_refused_too() {
    for text in [
        r#"{"type":"hello","v":1,"heartbeatMs":0,"maxFrameBytes":1}"#,
        r#"{"type":"hello","v":1,"heartbeatMs":-5,"maxFrameBytes":1}"#,
        r#"{"type":"hello","v":1,"heartbeatMs":1,"maxFrameBytes":"big"}"#,
        r#"{"type":"hello","v":-1,"heartbeatMs":1,"maxFrameBytes":1}"#,
        r#"{"type":"hello","v":1e300,"heartbeatMs":1,"maxFrameBytes":1}"#,
        r#"{"type":"request","id":"","frame":1}"#,
        r#"{"type":"request","id":"ok"}"#,
        r#"{"type":"reconnect","v":1,"afterMs":-1,"reason":"drain"}"#,
        r#"{"type":"error"}"#,
        r#"{"type":7}"#,
        r#"{"frame":1}"#,
        "null",
        "",
    ] {
        assert_eq!(decode_node_frame(text), None, "{text}");
    }
}

/// The first is an input of the nightly fuzz run, and a seed of its corpus.
#[test]
fn a_frame_reads_back_the_same_whatever_its_keys_are_called() {
    let found = include_str!("../../../fuzz/corpus/device_frame/devi-response-named-key");
    let alone = r#"{"type":"response","id":"r_1","frame":{"$serde_json::private::RawValue":"1"}}"#;
    for text in [found, alone] {
        let frame = decode_device_frame(text).unwrap();
        let encoded = frame.encode();
        assert_eq!(decode_device_frame(&encoded), Some(frame));
        let read: Value = serde_json::from_str(&encoded).unwrap();
        assert!(read["frame"].is_object(), "{encoded}");
    }
}

#[test]
fn ids_are_short_and_token_safe() {
    assert!(is_id("a"));
    assert!(is_id(&"Z9_-".repeat(16)));
    assert!(!is_id(""));
    assert!(!is_id(&"a".repeat(65)));
    assert!(!is_id("a b"));
    assert!(!is_id("é"));
    assert!(!is_id("a/b"));
}

proptest! {
    #[test]
    fn decoding_never_panics_on_any_text(text in ".{0,256}") {
        let _ = decode_node_frame(&text);
        let _ = decode_device_frame(&text);
    }

    #[test]
    fn a_request_id_survives_only_when_it_is_an_id(id in "[ -~]{0,70}") {
        let text = json!({ "type": "request", "id": id, "frame": 1 }).to_string();
        prop_assert_eq!(decode_node_frame(&text).is_some(), is_id(&id));
    }
}
