//! Content decoding before redaction: every encoding is scrubbed after decoding, a bomb is
//! stopped by the cap or the ratio before it is held in memory, and an empty encoded body (a
//! `HEAD`, a 204) reads as empty. A body decoded whole, for a reader, has the cap alone.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::io::Write;
use std::sync::Arc;

use bma_broker::{Decoder, LimitsInput, Scope, decode_whole};
use bma_types::Code;
use http::Method;
use support::{binding, broker, call, reply, single};

fn gzip(body: &[u8], level: u32) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(level));
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

fn brotli(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = brotli::CompressorWriter::new(&mut out, 4096, 11, 22);
    encoder.write_all(body).unwrap();
    drop(encoder);
    out
}

/// Reads `encoded` with `content-encoding: encoding` through a call.
async fn read(
    encoding: &'static str,
    encoded: Vec<u8>,
    method: Method,
    limits: LimitsInput,
) -> Result<Vec<u8>, Code> {
    let (net, pki, _server) = single(Arc::new(move |_| {
        reply(200, &[("content-encoding", encoding)], &encoded)
    }))
    .await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut request = call("https://api.example.com/", &hosts, &scope);
    request.method = method;
    request.limits = limits.into();
    let fetched = broker(&net, &pki)
        .fetch(request)
        .await
        .map_err(|r| r.code)?;
    fetched.body.collect().await.map(|b| b.to_vec())
}

#[tokio::test]
async fn brotli_bodies_are_decoded() {
    let text = b"plain words, decoded before the redactor reads them".repeat(50);
    let out = read("br", brotli(&text), Method::GET, LimitsInput::default())
        .await
        .unwrap();
    assert_eq!(out, text);
}

#[tokio::test]
async fn a_brotli_bomb_is_stopped_by_the_cap() {
    let bomb = brotli(&vec![0u8; 64 * 1024 * 1024]);
    assert!(bomb.len() < 64 * 1024, "the fixture is a bomb");
    let limits = LimitsInput {
        max_response_bytes: Some(1024 * 1024),
        ..LimitsInput::default()
    };
    assert_eq!(
        read("br", bomb, Method::GET, limits).await,
        Err(Code::HostResponseTooLarge)
    );
}

#[test]
fn a_brotli_bomb_never_hands_over_more_than_one_buffer_at_a_time() {
    let bomb = brotli(&vec![0u8; 32 * 1024 * 1024]);
    let mut decoder = Decoder::for_encoding(Some("br")).unwrap();
    let mut largest = 0;
    let mut total = 0;
    decoder
        .push(&bomb, &mut |bytes| {
            largest = largest.max(bytes.len());
            total += bytes.len();
            Ok(())
        })
        .unwrap();
    assert_eq!(total, 32 * 1024 * 1024);
    assert!(largest <= 64 * 1024, "{largest}");
}

#[tokio::test]
async fn the_ratio_cap_stops_a_bomb_under_the_byte_cap() {
    // 4 MiB of zeros in a few kilobytes: under the 16 MiB cap, far over 100 to 1.
    let bomb = gzip(&vec![0u8; 4 * 1024 * 1024], 9);
    assert_eq!(
        read("gzip", bomb, Method::GET, LimitsInput::default()).await,
        Err(Code::HostResponseTooLarge)
    );
    // A body that compresses less than 100 to 1 passes the same size.
    let words: Vec<u8> = (0..4 * 1024 * 1024u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let out = read("gzip", gzip(&words, 6), Method::GET, LimitsInput::default())
        .await
        .unwrap();
    assert_eq!(out.len(), words.len());
}

#[tokio::test]
async fn an_empty_encoded_body_reads_as_empty() {
    for encoding in ["gzip", "deflate", "br"] {
        let out = read(encoding, Vec::new(), Method::HEAD, LimitsInput::default()).await;
        assert_eq!(out, Ok(Vec::new()), "{encoding}");
    }
}

#[tokio::test]
async fn a_truncated_or_overlong_stream_is_refused() {
    let whole = brotli(b"some plain words to cut short");
    let cut = whole[..whole.len() / 2].to_vec();
    assert_eq!(
        read("br", cut, Method::GET, LimitsInput::default()).await,
        Err(Code::HostUnreachable)
    );
    let mut extra = whole.clone();
    extra.extend_from_slice(b"trailing");
    assert_eq!(
        read("br", extra, Method::GET, LimitsInput::default()).await,
        Err(Code::HostUnreachable)
    );
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    zlib.write_all(&b"some plain words to cut short".repeat(4))
        .unwrap();
    let zlib = zlib.finish().unwrap();
    for cut in [zlib.len() - 4, zlib.len() / 2] {
        let out = read(
            "deflate",
            zlib[..cut].to_vec(),
            Method::GET,
            LimitsInput::default(),
        )
        .await;
        assert_eq!(out, Err(Code::HostUnreachable), "deflate cut at {cut}");
    }
    let whole = read("deflate", zlib, Method::GET, LimitsInput::default())
        .await
        .unwrap();
    assert_eq!(whole, b"some plain words to cut short".repeat(4));
    let gz = gzip(b"some plain words to cut short", 6);
    assert_eq!(
        read(
            "gzip",
            gz[..gz.len() - 4].to_vec(),
            Method::GET,
            LimitsInput::default()
        )
        .await,
        Err(Code::HostUnreachable)
    );
}

#[tokio::test]
async fn a_large_window_brotli_stream_is_refused() {
    let text = b"plain words in a large window stream".repeat(20);
    let params = brotli::enc::BrotliEncoderParams {
        large_window: true,
        lgwin: 26,
        ..Default::default()
    };
    let mut encoded = Vec::new();
    brotli::BrotliCompress(&mut text.as_slice(), &mut encoded, &params).unwrap();
    assert_eq!(
        read("br", encoded, Method::GET, LimitsInput::default()).await,
        Err(Code::HostUnreachable)
    );
}

#[test]
fn a_body_decoded_whole_stops_at_its_cap() {
    // Zeros, then noise: a stream cut short at its end has all the zeros in it.
    let mut text = vec![0u8; 8 * 1024 * 1024];
    text.extend((0..64 * 1024u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8));
    let whole = |encoding, body: &[u8], max| {
        decode_whole(Decoder::for_encoding(Some(encoding)).unwrap(), body, max)
    };
    for (encoding, body) in [("gzip", gzip(&text, 9)), ("br", brotli(&text))] {
        assert!(body.len() * 100 < text.len(), "{encoding}: over the ratio");
        assert!(whole(encoding, &body, text.len()).unwrap() == text);
        let over = whole(encoding, &body, text.len() - 1);
        assert_eq!(over, Err(Code::HostResponseTooLarge), "{encoding}");
        // The cap comes before the missing end: the rest is never decoded.
        let cut = &body[..body.len() - 1];
        let over = whole(encoding, cut, 1024 * 1024);
        assert_eq!(over, Err(Code::HostResponseTooLarge), "{encoding}");
        let ends_early = whole(encoding, cut, text.len());
        assert_eq!(ends_early, Err(Code::HostUnreachable), "{encoding}");
        let goes_on = whole(encoding, &[&body[..], b" "].concat(), text.len());
        assert_eq!(goes_on, Err(Code::HostUnreachable), "{encoding}");
    }
}
