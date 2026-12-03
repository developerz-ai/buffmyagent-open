//! Each row of the versioning table, and that decoding never panics on any input.

use bma_proto::registry::{self, Direction, MESSAGES};
use bma_proto::{DecodeOutcome, DropReason, Drops, Envelope, Policy, decode, decode_text};
use bma_types::Code;
use proptest::prelude::*;
use serde_json::{Value, json};

fn refused_with(outcome: &DecodeOutcome) -> Option<Code> {
    match outcome {
        DecodeOutcome::Refuse(reply) => {
            assert!(!reply.ok);
            assert!(reply.t.ends_with(".result"));
            reply.code
        }
        _ => None,
    }
}

#[test]
fn unknown_protocol_or_missing_version_is_dropped_and_counted() {
    let drops = Drops::default();
    let cases = [
        (json!([1]), DropReason::NotAnObject),
        (
            json!({"v": 1, "t": "ping", "body": {}}),
            DropReason::UnknownProtocol,
        ),
        (
            json!({"p": "other", "v": 1, "t": "ping"}),
            DropReason::UnknownProtocol,
        ),
        (
            json!({"p": "bma.helper", "t": "ping"}),
            DropReason::NoVersion,
        ),
        (
            json!({"p": "bma.helper", "v": "1", "t": "ping"}),
            DropReason::NoVersion,
        ),
        (
            json!({"p": "bma.helper", "v": 0, "t": "ping"}),
            DropReason::NoVersion,
        ),
        (
            json!({"p": "bma.helper", "v": 1.5, "t": "ping"}),
            DropReason::NoVersion,
        ),
    ];
    for (frame, reason) in cases {
        let outcome = decode(&frame, &Policy::default());
        assert_eq!(outcome, DecodeOutcome::Drop(reason), "{frame}");
        if let DecodeOutcome::Drop(reason) = outcome {
            drops.record(reason);
        }
    }
    assert_eq!(drops.total(), 7);
    assert_eq!(
        decode_text("not json", &Policy::default()),
        DecodeOutcome::Drop(DropReason::NotAnObject)
    );
}

#[test]
fn a_version_outside_the_helpers_range_is_unsupported() {
    for v in [2, 7, u64::from(u32::MAX) + 1] {
        let frame = json!({"p": "bma.helper", "v": v, "t": "ping", "body": {}});
        let outcome = decode(&frame, &Policy::default());
        let expected = (v <= u64::from(u32::MAX)).then_some(Code::HelperUnsupported);
        assert_eq!(refused_with(&outcome), expected, "v {v}");
    }
    let two = Policy {
        min: 2,
        max: 3,
        update_required: false,
    };
    let frame = json!({"p": "bma.helper", "v": 1, "t": "ping", "body": {}});
    assert_eq!(
        refused_with(&decode(&frame, &two)),
        Some(Code::HelperUnsupported)
    );
}

#[test]
fn an_unknown_type_is_unsupported_and_not_echoed() {
    for t in ["teleport", "hello", "status", "", "../../etc", "A_SHOUT"] {
        let frame = json!({"p": "bma.helper", "v": 1, "t": t, "body": {}});
        let outcome = decode(&frame, &Policy::default());
        assert_eq!(refused_with(&outcome), Some(Code::HelperUnsupported), "{t}");
    }
    let frame = json!({"p": "bma.helper", "v": 1, "t": "../../etc", "body": {}});
    let DecodeOutcome::Refuse(reply) = decode(&frame, &Policy::default()) else {
        panic!("not refused");
    };
    assert_eq!(reply.t, "unknown.result");
    assert!(!serde_json::to_string(&reply).unwrap().contains("etc"));
}

#[test]
fn an_unknown_body_field_is_ignored_except_in_exec() {
    let frame = json!({"p": "bma.helper", "v": 1, "t": "ping", "body": {"later": true}});
    let DecodeOutcome::Accept(envelope) = decode(&frame, &Policy::default()) else {
        panic!("ping refused");
    };
    let _: bma_proto::messages::Empty = envelope.body_as().unwrap();
    let exec = Envelope::new("exec", &json!({"xfer": "x1", "extra": 1})).unwrap();
    assert_eq!(
        exec.body_as::<bma_proto::messages::ExecXfer>(),
        Err(Code::HelperUnsupported)
    );
    assert!(registry::lookup("exec").unwrap().strict);
    assert!(registry::lookup("exec.batch").unwrap().strict);
    assert!(registry::lookup("exec.cancel").unwrap().strict);
    assert_eq!(MESSAGES.iter().filter(|m| m.strict).count(), 3);
    let not_an_object = json!({"p": "bma.helper", "v": 1, "t": "ping", "body": [1]});
    assert_eq!(
        refused_with(&decode(&not_an_object, &Policy::default())),
        Some(Code::HelperUnsupported)
    );
}

#[test]
fn below_min_helper_version_only_four_types_are_answered() {
    let policy = Policy {
        update_required: true,
        ..Policy::default()
    };
    let mut answered = Vec::new();
    for kind in MESSAGES
        .iter()
        .filter(|m| m.direction == Direction::NodeRequest)
    {
        let frame = json!({"p": "bma.helper", "v": 1, "t": kind.t, "body": {}});
        match decode(&frame, &policy) {
            DecodeOutcome::Accept(envelope) => answered.push(envelope.t),
            other => assert_eq!(
                refused_with(&other),
                Some(Code::HelperUpdateRequired),
                "{}",
                kind.t
            ),
        }
    }
    answered.sort();
    assert_eq!(answered, ["kill", "ping", "resume", "update.check"]);
}

#[test]
fn every_node_request_type_is_accepted_by_a_current_helper() {
    for kind in MESSAGES
        .iter()
        .filter(|m| m.direction == Direction::NodeRequest)
    {
        let frame = json!({"p": "bma.helper", "v": 1, "t": kind.t});
        assert!(
            matches!(decode(&frame, &Policy::default()), DecodeOutcome::Accept(_)),
            "{}",
            kind.t
        );
    }
    let names: std::collections::BTreeSet<_> = MESSAGES.iter().map(|m| m.t).collect();
    assert_eq!(names.len(), MESSAGES.len(), "a type is listed twice");
}

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        any::<f64>().prop_map(Value::from),
        ".{0,12}".prop_map(Value::String),
        prop_oneof![
            Just("bma.helper"),
            Just("ping"),
            Just("exec"),
            Just("p"),
            Just("v")
        ]
        .prop_map(|s| Value::String(s.into())),
    ];
    leaf.prop_recursive(4, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(
                prop_oneof![
                    Just("p".to_owned()),
                    Just("v".to_owned()),
                    Just("t".to_owned()),
                    Just("body".to_owned()),
                    ".{0,6}"
                ],
                inner,
                0..6
            )
            .prop_map(|map| Value::Object(map.into_iter().collect())),
        ]
    })
}

proptest! {
    #[test]
    fn decode_never_panics_on_any_value(frame in json_value(), stale in any::<bool>()) {
        let policy = Policy { update_required: stale, ..Policy::default() };
        if let DecodeOutcome::Refuse(reply) = decode(&frame, &policy) {
            prop_assert!(!reply.ok && reply.code.is_some());
        }
    }

    #[test]
    fn decode_never_panics_on_any_text(text in ".{0,256}", bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        let _ = decode_text(&text, &Policy::default());
        let _ = decode_text(&String::from_utf8_lossy(&bytes), &Policy::default());
    }
}
