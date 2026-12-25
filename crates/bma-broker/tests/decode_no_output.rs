//! Encoded bodies with much input and little or no output: a decoder reads them to their end, and
//! a call reads only so much of one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::io::Write;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use bma_broker::{Decoder, LimitsInput, Scope};
use bma_types::Code;
use support::{binding, broker, call, reply, single};

const MIB: usize = 1024 * 1024;
/// A stored block of deflate that holds nothing.
const EMPTY_BLOCK: [u8; 5] = [0, 0, 0, 0xff, 0xff];
/// The last stored block, which holds the byte `A`.
const LAST_BLOCK: [u8; 6] = [1, 1, 0, 0xfe, 0xff, b'A'];

/// `head`, empty blocks of about `size` bytes, the byte `A`, and the `tail` that checks it.
fn blocks(head: &[u8], size: usize, tail: &[u8]) -> Vec<u8> {
    let empty = EMPTY_BLOCK.repeat(size / EMPTY_BLOCK.len());
    [head, &empty, &LAST_BLOCK, tail].concat()
}

fn gzip(size: usize) -> Vec<u8> {
    let head = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    // The CRC-32 of `A`, and its length.
    blocks(&head, size, &[0x8b, 0x9e, 0xd9, 0xd3, 1, 0, 0, 0])
}

fn deflate(size: usize) -> Vec<u8> {
    // The Adler-32 of `A`.
    blocks(&[0x78, 0x01], size, &[0, 0x42, 0, 0x42])
}

/// More than 2^24 commands that hand out nothing, then the byte `A`. Each command names a
/// dictionary word of four letters and the transform that leaves out all four, in 15 bits: the
/// decoder crate tests itself with such a stream (its `tests/bit_reader_streaming.rs`).
fn brotli() -> Vec<u8> {
    const COMMAND: u16 = 2052 << 1;
    let eight = (0..8).fold(0u128, |all, i| all | (u128::from(COMMAND) << (15 * i)));
    let mut stream = vec![0x02, 0, 0, 0, 0x44, 0x50, 0x09, 0xa2, 0x48, 0xa8];
    stream.extend(eight.to_le_bytes()[..15].repeat((1 << 21) + 1024));
    stream.extend((COMMAND | 1 << 15).to_le_bytes());
    stream
}

/// Decodes `body` in pieces of 16 KiB on a thread of its own, and waits a minute for it.
fn decoded(encoding: &'static str, body: Vec<u8>) -> Result<Vec<u8>, Code> {
    let (done, result) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut decoder = Decoder::for_encoding(Some(encoding)).unwrap();
        let mut run = || {
            let mut sink = |bytes: &[u8]| {
                out.extend_from_slice(bytes);
                Ok(())
            };
            for piece in body.chunks(16 * 1024) {
                decoder.push(piece, &mut sink)?;
            }
            decoder.finish(&mut sink)
        };
        let ended = run();
        let _ = done.send(ended.map(|()| out));
    });
    result
        .recv_timeout(Duration::from_secs(60))
        .expect("the decoder came to an end")
}

#[test]
fn a_decoder_reads_much_input_without_output_to_its_end() {
    for (encoding, body) in [
        ("gzip", gzip(4 * MIB)),
        ("deflate", deflate(4 * MIB)),
        ("br", brotli()),
    ] {
        assert_eq!(decoded(encoding, body), Ok(b"A".to_vec()), "{encoding}");
    }
}

/// Reads `body` through a call, with how it ended.
async fn read(encoding: &'static str, body: Vec<u8>) -> Result<usize, Code> {
    let (net, pki, _server) = single(Arc::new(move |_| {
        reply(200, &[("content-encoding", encoding)], &body)
    }))
    .await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut request = call("https://api.example.com/", &hosts, &scope);
    request.limits = LimitsInput::default().into();
    let fetched = broker(&net, &pki)
        .fetch(request)
        .await
        .map_err(|refusal| refusal.code)?;
    fetched.body.collect().await.map(|bytes| bytes.len())
}

#[tokio::test]
async fn a_call_stops_input_that_runs_ahead_of_its_output() {
    for (encoding, long, short) in [
        ("gzip", gzip(4 * MIB), gzip(MIB / 2)),
        ("deflate", deflate(4 * MIB), deflate(MIB / 2)),
    ] {
        let refused = Err(Code::HostResponseTooLarge);
        assert_eq!(read(encoding, long).await, refused, "{encoding}");
        assert_eq!(read(encoding, short).await, Ok(1), "{encoding}");
    }
    assert_eq!(read("br", brotli()).await, Err(Code::HostResponseTooLarge));
}

#[tokio::test]
async fn a_body_flushed_after_every_few_bytes_is_read_whole() {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    for i in 0..200_000u32 {
        let piece = i.wrapping_mul(2_654_435_761).to_le_bytes();
        encoder.write_all(&piece).unwrap();
        encoder.write_all(&piece).unwrap();
        encoder.flush().unwrap();
    }
    let body = encoder.finish().unwrap();
    assert!(body.len() > 2 * MIB, "larger encoded than decoded");
    assert_eq!(read("gzip", body).await, Ok(1_600_000));
}
