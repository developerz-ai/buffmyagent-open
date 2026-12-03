//! Large requests over many frames: intact when whole, refused and freed when not.

use bma_proto::Envelope;
use bma_proto::chunk::{Reassembler, chunk, split};
use bma_proto::size::{
    CHUNK_RAW_BYTES, FRAME_MAX_BYTES, INLINE_MAX_BYTES, TRANSFER_IDLE_MS, TRANSFER_MAX_BYTES,
    TRANSFERS_MAX, inline_text,
};
use bma_types::Code;
use serde_json::json;

/// Bytes that are not one repeated value, so a reordering would show.
fn request_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

/// The tunnel's request frame around `frame`, with the longest id the tunnel allows.
fn tunnel_request(frame: &Envelope) -> String {
    json!({"type": "request", "id": "a".repeat(64), "frame": frame}).to_string()
}

#[test]
fn a_five_mib_request_arrives_intact() {
    let bytes = request_bytes(5 * 1024 * 1024);
    let pieces = split("x_5mib", &bytes).unwrap();
    assert_eq!(pieces.len(), bytes.len().div_ceil(CHUNK_RAW_BYTES));
    let mut helper = Reassembler::new();
    for (now, piece) in pieces.iter().enumerate() {
        let answer = helper.accept(piece, now as u64).unwrap();
        assert!(answer.received <= bytes.len() as u64);
    }
    assert_eq!(helper.take("x_5mib", 1_000).unwrap(), bytes);
    assert_eq!((helper.open_transfers(), helper.held_bytes()), (0, 0));
}

#[test]
fn a_missing_chunk_is_refused_and_freed() {
    let pieces = split("x_gap", &request_bytes(3 * CHUNK_RAW_BYTES)).unwrap();
    let mut helper = Reassembler::new();
    helper.accept(&pieces[0], 0).unwrap();
    assert_eq!(helper.accept(&pieces[2], 1), Err(Code::HelperFrameTooLarge));
    assert_eq!((helper.open_transfers(), helper.held_bytes()), (0, 0));

    // The last piece never came: `exec` with `{ xfer }` is refused, and the transfer freed.
    helper.accept(&pieces[0], 2).unwrap();
    helper.accept(&pieces[1], 3).unwrap();
    assert_eq!(helper.take("x_gap", 4), Err(Code::HelperFrameTooLarge));
    assert_eq!((helper.open_transfers(), helper.held_bytes()), (0, 0));

    // A transfer that starts past its first piece.
    assert_eq!(helper.accept(&pieces[1], 5), Err(Code::HelperFrameTooLarge));
    assert_eq!(helper.take("never", 6), Err(Code::HelperFrameTooLarge));
}

#[test]
fn a_duplicate_chunk_is_refused_and_freed() {
    let pieces = split("x_dup", &request_bytes(2 * CHUNK_RAW_BYTES)).unwrap();
    let mut helper = Reassembler::new();
    helper.accept(&pieces[0], 0).unwrap();
    assert_eq!(helper.accept(&pieces[0], 1), Err(Code::HelperFrameTooLarge));
    assert_eq!((helper.open_transfers(), helper.held_bytes()), (0, 0));

    // After the last piece, nothing more is taken for that transfer.
    helper.accept(&pieces[0], 2).unwrap();
    helper.accept(&pieces[1], 3).unwrap();
    assert_eq!(helper.accept(&pieces[1], 4), Err(Code::HelperFrameTooLarge));
    assert_eq!(helper.held_bytes(), 0);
}

#[test]
fn forty_one_mib_is_refused_by_the_sender_and_the_receiver() {
    let bytes = request_bytes(41 * 1024 * 1024);
    assert_eq!(
        split("x_big", &bytes).err(),
        Some(Code::HelperFrameTooLarge)
    );
    assert_eq!(split("x_empty", &[]).err(), Some(Code::HelperFrameTooLarge));

    // A node that ignores the cap: the piece that crosses 40 MiB refuses the transfer.
    let mut helper = Reassembler::new();
    let mut refused = None;
    for (seq, data) in bytes.chunks(CHUNK_RAW_BYTES).enumerate() {
        let piece = chunk("x_big", seq as u32, false, data).unwrap();
        if let Err(code) = helper.accept(&piece, seq as u64) {
            refused = Some((code, seq));
            break;
        }
    }
    let (code, seq) = refused.expect("41 MiB was accepted");
    assert_eq!(code, Code::HelperFrameTooLarge);
    // 341 full pieces are 40,920 KiB; the 342nd (seq 341) crosses 40 MiB.
    assert_eq!(seq, TRANSFER_MAX_BYTES / CHUNK_RAW_BYTES);
    assert_eq!((helper.open_transfers(), helper.held_bytes()), (0, 0));
}

#[test]
fn a_transfer_idle_past_sixty_seconds_is_dropped() {
    let pieces = split("x_idle", &request_bytes(2 * CHUNK_RAW_BYTES)).unwrap();
    let mut helper = Reassembler::new();
    helper.accept(&pieces[0], 1_000).unwrap();
    helper.sweep(1_000 + TRANSFER_IDLE_MS);
    assert_eq!(helper.open_transfers(), 1, "exactly 60 s is still alive");
    assert_eq!(
        helper.accept(&pieces[1], 1_000 + 61_000),
        Err(Code::HelperFrameTooLarge)
    );
    assert_eq!((helper.open_transfers(), helper.held_bytes()), (0, 0));
}

#[test]
fn at_most_four_transfers_are_open_at_once() {
    let mut helper = Reassembler::new();
    for n in 0..TRANSFERS_MAX {
        helper
            .accept(&chunk(&format!("x{n}"), 0, false, b"a").unwrap(), 0)
            .unwrap();
    }
    let fifth = chunk("x_fifth", 0, false, b"a").unwrap();
    assert_eq!(helper.accept(&fifth, 0), Err(Code::HelperBusy));
    helper.take("x0", 0).unwrap_err();
    helper.accept(&fifth, 0).unwrap();
}

#[test]
fn a_bad_piece_is_refused_without_echo() {
    let mut helper = Reassembler::new();
    let mut piece = chunk("x_bad", 0, true, b"abc").unwrap();
    piece.data_b64 = "not base64!".into();
    assert_eq!(helper.accept(&piece, 0), Err(Code::HelperFrameTooLarge));
    piece.xfer = "no spaces".into();
    assert_eq!(helper.accept(&piece, 0), Err(Code::HelperUnsupported));
    assert_eq!(
        chunk("", 0, true, b"a").err(),
        Some(Code::HelperUnsupported)
    );
    // Oversized base64 is refused before it is decoded.
    piece.xfer = "x_bad".into();
    piece.data_b64 = "A".repeat(CHUNK_RAW_BYTES / 3 * 4 + 8);
    assert_eq!(helper.accept(&piece, 0), Err(Code::HelperFrameTooLarge));
    assert_eq!(helper.held_bytes(), 0);
}

#[test]
fn the_largest_chunk_fits_inline_and_one_byte_more_is_refused() {
    let largest = chunk(
        &"x".repeat(64),
        u32::MAX,
        false,
        &vec![0xff; CHUNK_RAW_BYTES],
    )
    .unwrap();
    let envelope = Envelope::new("chunk", &largest).unwrap();
    let inline = inline_text(&envelope).unwrap();
    assert!(inline.len() <= INLINE_MAX_BYTES, "{}", inline.len());
    let wrapped = tunnel_request(&envelope);
    assert!(
        wrapped.len() < INLINE_MAX_BYTES && wrapped.len() < FRAME_MAX_BYTES,
        "{}",
        wrapped.len()
    );

    let one_more = chunk("x", 0, false, &vec![0; CHUNK_RAW_BYTES + 1]);
    assert_eq!(one_more.err(), Some(Code::HelperFrameTooLarge));
}

#[test]
fn a_large_transfer_grows_in_steps_and_leaves_at_its_own_size() {
    use bma_proto::chunk::{Reassembler, split};
    let bytes: Vec<u8> = (0..3_000_000_u32).map(|n| n as u8).collect();
    let mut open = Reassembler::new();
    let mut grown = 0;
    let mut last = 0;
    for piece in split("big", &bytes).unwrap() {
        open.accept(&piece, 0).unwrap();
        let held = open.held_bytes();
        assert!(held > last);
        last = held;
        grown += 1;
    }
    assert!(grown > 1);
    let taken = open.take("big", 0).unwrap();
    assert_eq!(taken, bytes);
    assert_eq!(
        taken.capacity(),
        taken.len(),
        "no spare room left on the request"
    );
}
