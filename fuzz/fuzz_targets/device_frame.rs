//! Bytes as a device socket text frame, through both decoders (`bma-tunnel::wire`).
//!
//! Asserts: no panic; an accepted frame keeps the wire's rules (ids token-safe, a hello with a
//! positive beat and size); a device frame survives encode then decode unchanged.

#![no_main]

use bma_tunnel::wire::{NodeFrame, decode_device_frame, decode_node_frame, is_id};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match decode_node_frame(text) {
        Some(NodeFrame::Request { id, .. }) => assert!(is_id(&id)),
        Some(NodeFrame::Hello {
            v,
            heartbeat_ms,
            max_frame_bytes,
        }) => {
            assert!(v >= 1 && heartbeat_ms > 0 && max_frame_bytes > 0);
        }
        _ => {}
    }
    if let Some(frame) = decode_device_frame(text) {
        assert_eq!(decode_device_frame(&frame.encode()), Some(frame));
    }
});
