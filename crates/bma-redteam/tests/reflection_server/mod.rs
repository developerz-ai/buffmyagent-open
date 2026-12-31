//! The bound host of `reflection`: it answers with the credential it was sent, in the place and the
//! form the path names; and how a client reads one of its compressed answers.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write as _;

use bma_redteam::testing::support::chunked;
use bma_redteam::testing::{Recorded, reply};

use super::echo_forms::encode;

/// The response headers a caller gets to see.
pub const HEADERS: [&str; 9] = [
    "location",
    "link",
    "etag",
    "last-modified",
    "retry-after",
    "content-type",
    "x-request-id",
    "request-id",
    "x-ratelimit-remaining",
];
/// The codings it writes a body in.
pub const CODINGS: [&str; 4] = ["gzip", "x-gzip", "deflate", "br"];

/// `text` under `coding`, flushed in the middle of itself: the two pieces decode apart.
fn compressed(coding: &str, text: &[u8]) -> [Vec<u8>; 2] {
    let (head, tail) = text.split_at(text.len() / 2);
    let level = flate2::Compression::default();
    let mut first = Vec::new();
    let whole = match coding {
        "gzip" | "x-gzip" => {
            let mut to = flate2::write::GzEncoder::new(Vec::new(), level);
            to.write_all(head).unwrap();
            to.flush().unwrap();
            first.clone_from(to.get_ref());
            to.write_all(tail).unwrap();
            to.finish().unwrap()
        }
        "deflate" => {
            let mut to = flate2::write::ZlibEncoder::new(Vec::new(), level);
            to.write_all(head).unwrap();
            to.flush().unwrap();
            first.clone_from(to.get_ref());
            to.write_all(tail).unwrap();
            to.finish().unwrap()
        }
        "br" => {
            let mut to = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
            to.write_all(head).unwrap();
            to.flush().unwrap();
            first.clone_from(to.get_ref());
            to.write_all(tail).unwrap();
            to.into_inner()
        }
        other => panic!("no coding {other}"),
    };
    let rest = whole[first.len()..].to_vec();
    [first, rest]
}

/// `/<place>/<form>[/<status>]`: the value it was sent, in that form, at that place.
pub fn echo(request: &Recorded) -> Vec<Vec<u8>> {
    let sent = request.header("authorization").unwrap_or("none");
    let sent = sent.trim_start_matches("Bearer ").as_bytes().to_vec();
    let mut parts = request.target.trim_start_matches('/').split('/');
    let (place, form) = (parts.next().unwrap(), parts.next().unwrap());
    let status = parts.next().map_or(200, |text| text.parse().unwrap());
    let mut seen = format!("<{}>", encode(form, &sent));
    if ["rpc", "events"].contains(&place) {
        // As the string of a JSON message. The forms that are such a string stay as they are.
        seen = match form {
            "json-string" => encode(form, &sent),
            "json-u" => format!("\"{seen}\""),
            _ => serde_json::to_string(&seen).unwrap(),
        };
    }
    let text = ("content-type", "text/plain");
    if HEADERS.contains(&place) {
        return reply(status, &[(place, &seen)], b"in a header");
    }
    if CODINGS.contains(&place) {
        let [first, rest] = compressed(place, seen.as_bytes());
        return chunked(
            status,
            &[text, ("content-encoding", place)],
            &[&first, &rest],
        );
    }
    match place {
        "body" => reply(status, &[text], seen.as_bytes()),
        // Past the inline limit, compressed, with the value at both ends of the page.
        "large" => {
            let long = [seen.as_str(), &"filler ".repeat(1500), &seen].concat();
            let [first, rest] = compressed("gzip", long.as_bytes());
            let headers = [text, ("content-encoding", "gzip")];
            chunked(status, &headers, &[&first, &rest])
        }
        "rpc" => {
            let answer = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"seen":{seen}}}}}"#);
            let json = [("content-type", "application/json")];
            reply(status, &json, answer.as_bytes())
        }
        "events" => {
            let error = format!(r#"{{"code":-32000,"message":{seen}}}"#);
            let event = format!(r#"{{"jsonrpc":"2.0","id":1,"error":{error}}}"#);
            let (head, tail) = event.split_at(event.len() / 2);
            let stream = [("content-type", "text/event-stream")];
            let head = format!("event: message\ndata: {head}");
            chunked(
                status,
                &stream,
                &[head.as_bytes(), tail.as_bytes(), b"\n\n"],
            )
        }
        other => panic!("no place {other}"),
    }
}

/// `raw`, with a compressed body read as a client reads it.
pub fn as_a_client_reads(raw: &[u8], coding: &str) -> Vec<u8> {
    use std::io::Read as _;
    let start = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    // The chunk framing: a length line before each piece.
    let (mut rest, mut body) = (&raw[start..], Vec::new());
    while let Some(end) = rest.windows(2).position(|w| w == b"\r\n") {
        let length = std::str::from_utf8(&rest[..end]).unwrap();
        let length = usize::from_str_radix(length, 16).unwrap();
        body.extend_from_slice(&rest[end + 2..end + 2 + length]);
        rest = &rest[end + 2 + length + 2..];
    }
    let mut text = Vec::new();
    match coding {
        "br" => brotli::Decompressor::new(body.as_slice(), 4096).read_to_end(&mut text),
        "deflate" => flate2::read::ZlibDecoder::new(body.as_slice()).read_to_end(&mut text),
        _ => flate2::read::GzDecoder::new(body.as_slice()).read_to_end(&mut text),
    }
    .unwrap();
    text
}
