//! Bodies as a client encodes them, and tool calls to put in them.

#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::io::Write;

use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};

/// The JSON-RPC message that calls `tool`.
pub fn tool_call(tool: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}"}}}}"#)
}

/// `body` under the content coding `coding`; `raw-deflate` is deflate without its zlib frame.
pub fn encoded(coding: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match coding {
        "gzip" => {
            let mut encoder = GzEncoder::new(&mut out, Compression::default());
            encoder.write_all(body).unwrap();
            encoder.finish().unwrap();
        }
        "deflate" => {
            let mut encoder = ZlibEncoder::new(&mut out, Compression::default());
            encoder.write_all(body).unwrap();
            encoder.finish().unwrap();
        }
        "raw-deflate" => {
            let mut encoder = DeflateEncoder::new(&mut out, Compression::default());
            encoder.write_all(body).unwrap();
            encoder.finish().unwrap();
        }
        "br" => {
            let mut encoder = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
            encoder.write_all(body).unwrap();
            drop(encoder);
        }
        other => panic!("no encoder for {other}"),
    }
    out
}

/// `zeros` zero bytes, then 64 KiB that no encoding makes smaller: a stream cut short at its end
/// has all the zeros in it.
pub fn zeros_then_noise(zeros: usize) -> Vec<u8> {
    let noise = (0..64 * 1024u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8);
    let mut text = vec![0; zeros];
    text.extend(noise);
    text
}

/// `text`, under 64 KiB, in Brotli that holds it uncompressed (RFC 7932, section 9.2), as an
/// encoder writes what it cannot make smaller.
pub fn stored_brotli(text: &[u8]) -> Vec<u8> {
    let length = u32::try_from(text.len() - 1).unwrap();
    let head = (1 << 23 | length << 7 | 0x0b).to_le_bytes();
    [&head[..3], text, b"\x03"].concat()
}

/// `text`, under 256 bytes, as one zstd frame that holds it uncompressed.
pub fn zstd_frame(text: &[u8]) -> Vec<u8> {
    let size = u8::try_from(text.len()).unwrap();
    let block = (u32::from(size) << 3 | 1).to_le_bytes();
    [b"\x28\xb5\x2f\xfd\x20", &[size][..], &block[..3], text].concat()
}

/// Adler-32, the end of a zlib stream.
fn adler32(bytes: &[u8]) -> [u8; 4] {
    let (mut a, mut b) = (1u32, 0u32);
    for byte in bytes {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16 | a).to_be_bytes()
}

/// A body two servers that decode `deflate` read in two ways: with the zlib frame it is spaces and
/// noise, and without it `message`. Both readings are checked here.
pub fn two_deflate_readings(message: &[u8]) -> Vec<u8> {
    // The frame's head and the head of a stored block, each also the other reading's: there the
    // block starts at the first byte and is 0x200d long, here at the third and 0xdff2 long.
    let head = [0x48, 0x0d, 0x20, 0xf2, 0xdf, 0x0d, 0x20];
    let mut held = vec![b' '; 0x200d - 2];
    held.extend(encoded("raw-deflate", message));
    held.resize(0xdff2, 0);
    let last = [1, 0, 0, 0xff, 0xff];
    let body = [&head[..], &held, &last, &adler32(&held)].concat();

    let read = |framed: bool| {
        let mut out = Vec::with_capacity(1 << 17);
        flate2::Decompress::new(framed)
            .decompress_vec(&body, &mut out, flate2::FlushDecompress::Finish)
            .unwrap();
        out
    };
    assert_eq!(read(true), held);
    assert_eq!(read(false).trim_ascii_start(), message);
    body
}
