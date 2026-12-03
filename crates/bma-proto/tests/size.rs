//! For every message type: an envelope at the inline limit, filled with the worst escaping JSON
//! has, still fits a tunnel frame inside the tunnel's wrapper. One byte more is not inline.

use bma_proto::registry::MESSAGES;
use bma_proto::size::{
    FRAME_MAX_BYTES, INLINE_MAX_BYTES, TUNNEL_DEADLINE_MAX_MS, inline_text, tunnel_deadline_ms,
};
use bma_proto::{Envelope, Reply};
use bma_types::Code;
use serde_json::{Value, json};

/// The byte JSON escapes the most: a control character, 1 byte in, `\u0001` (6 bytes) out.
const WORST: char = '\u{1}';

fn text(envelope: &Envelope) -> Result<String, Code> {
    serde_json::to_string(envelope).map_err(|_| Code::HelperUnsupported)
}

/// An envelope of type `t` whose serialized size is exactly `target`, padded with `WORST`.
fn envelope_of_size(t: &str, target: usize) -> Result<Envelope, Code> {
    let base = text(&Envelope::new(t, &json!({ "pad": "" }))?)?.len();
    let room = target - base;
    let pad = format!(
        "{}{}",
        WORST.to_string().repeat(room / 6),
        "a".repeat(room % 6)
    );
    let envelope = Envelope::new(t, &json!({ "pad": pad }))?;
    assert_eq!(text(&envelope)?.len(), target);
    Ok(envelope)
}

#[test]
fn the_largest_inline_envelope_of_every_type_fits_a_frame() {
    for kind in MESSAGES {
        let envelope = envelope_of_size(kind.t, INLINE_MAX_BYTES).unwrap();
        let inline = inline_text(&envelope).unwrap();
        assert_eq!(inline.len(), INLINE_MAX_BYTES, "{}", kind.t);

        // The tunnel parses the frame and serializes it again inside its wrapper.
        let frame: Value = serde_json::from_str(&inline).unwrap();
        for wrapper in [
            json!({"type": "request", "id": "a".repeat(64), "frame": frame}),
            json!({"type": "response", "id": "a".repeat(64), "frame": frame}),
            json!({"type": "frame", "frame": frame}),
        ] {
            let text = wrapper.to_string();
            assert!(text.len() < FRAME_MAX_BYTES, "{}: {}", kind.t, text.len());
        }

        let over = envelope_of_size(kind.t, INLINE_MAX_BYTES + 1).unwrap();
        assert_eq!(
            inline_text(&over),
            Err(Code::HelperFrameTooLarge),
            "{}",
            kind.t
        );
    }
}

#[test]
fn a_reply_is_measured_the_same_way() {
    let mut reply = Reply::ok("exec", &json!({})).unwrap();
    reply
        .body
        .insert("pad".into(), json!("\u{1}".repeat(INLINE_MAX_BYTES / 6)));
    assert_eq!(inline_text(&reply), Err(Code::HelperFrameTooLarge));
    reply.body.insert(
        "pad".into(),
        json!("\u{1}".repeat(INLINE_MAX_BYTES / 6 - 40)),
    );
    assert!(inline_text(&reply).is_ok());
}

#[test]
fn the_tunnel_deadline_is_the_message_deadline_plus_five_seconds_capped() {
    assert_eq!(tunnel_deadline_ms(30_000), 35_000);
    assert_eq!(tunnel_deadline_ms(595_000), TUNNEL_DEADLINE_MAX_MS);
    assert_eq!(tunnel_deadline_ms(u64::MAX), TUNNEL_DEADLINE_MAX_MS);
}
