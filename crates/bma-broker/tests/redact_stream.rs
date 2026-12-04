//! The redactor over a stream: a secret reflected in a response body never reaches the caller,
//! whatever chunk boundary splits it and whatever encoding it comes back in.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::io::Write;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bma_broker::{
    Credential, Flag, Injection, LimitsInput, Needles, Redactor, Scope, SecretBytes, Warning,
};
use bma_types::Code;
use support::{BOUND_IP, Net, Pki, Server, binding, broker, call, chunked, reply};

const SECRET: &[u8] = b"canary-stream-secret/+?";

fn forms(secret: &[u8]) -> Vec<Vec<u8>> {
    vec![
        secret.to_vec(),
        STANDARD.encode(secret).into_bytes(),
        URL_SAFE_NO_PAD.encode(secret).into_bytes(),
        hex::encode(secret).into_bytes(),
        hex::encode_upper(secret).into_bytes(),
        b"canary-stream-secret%2F%2B%3F".to_vec(),
        b"canary-stream-secret%2f%2b%3f".to_vec(),
    ]
}

#[test]
fn every_form_split_at_every_offset_is_scrubbed() {
    let secret = SecretBytes::new(SECRET.to_vec());
    let (needles, warnings) = Needles::build(&[&secret], &[]).unwrap();
    assert!(warnings.is_empty());
    for form in forms(SECRET) {
        let body = [b"before ".as_slice(), &form, b" after"].concat();
        for split in 0..=body.len() {
            let mut redactor = Redactor::new(needles.clone());
            let mut out = redactor.push(&body[..split]).to_vec();
            out.extend_from_slice(&redactor.push(&body[split..]));
            out.extend_from_slice(&redactor.finish());
            assert_eq!(
                out,
                b"before [redacted] after",
                "split {split} of {}",
                String::from_utf8_lossy(&form)
            );
            assert_eq!(redactor.count(), 1);
        }
    }
}

#[test]
fn a_secret_inside_a_larger_base64_text_is_scrubbed_at_every_offset() {
    let secret = SecretBytes::new(SECRET.to_vec());
    let (needles, _) = Needles::build(&[&secret], &[]).unwrap();
    for prefix in ["", "B", "Be", "Bearer ", "{\"token\":\""] {
        for suffix in ["", "\"}", "x", "xy"] {
            let text = [prefix.as_bytes(), SECRET, suffix.as_bytes()].concat();
            for encoded in [STANDARD.encode(&text), URL_SAFE_NO_PAD.encode(&text)] {
                let (out, hits) = needles.scrub(encoded.as_bytes());
                assert!(hits > 0, "{prefix:?} {suffix:?} {encoded}");
                // What is left cannot be decoded back into the secret.
                let left = String::from_utf8(out).unwrap();
                assert!(!left.contains(&STANDARD.encode(SECRET)[4..20]), "{left}");
            }
        }
    }
}

#[test]
fn a_short_secret_does_not_scrub_unrelated_base64() {
    // 6 bytes: its embedded base64 forms are 6 to 7 characters, under the 8-character floor.
    let secret = SecretBytes::new(b"pa55wd".to_vec());
    let (needles, warnings) = Needles::build(&[&secret], &[]).unwrap();
    assert_eq!(warnings, [Warning::ShortSecret]);
    // At byte offset 1, characters 2 to 8 depend on the secret alone: exactly its embedded form.
    let shifted = STANDARD.encode(b"xpa55wd");
    let inner = &shifted[2..9];
    let unrelated = format!("QUFB{inner}QUFB");
    let (out, hits) = needles.scrub(unrelated.as_bytes());
    assert_eq!((out, hits), (unrelated.into_bytes(), 0));
}

#[test]
fn one_byte_chunks_are_scrubbed_too() {
    let secret = SecretBytes::new(SECRET.to_vec());
    let (needles, _) = Needles::build(&[&secret], &[]).unwrap();
    let body = [SECRET, b"|", SECRET].concat();
    let mut redactor = Redactor::new(needles);
    let mut out = Vec::new();
    for byte in &body {
        out.extend_from_slice(&redactor.push(&[*byte]));
    }
    out.extend_from_slice(&redactor.finish());
    assert_eq!(out, b"[redacted]|[redacted]");
}

#[test]
fn a_secret_under_four_bytes_cannot_be_scrubbed_and_is_refused() {
    let secret = SecretBytes::new(b"abc".to_vec());
    assert_eq!(
        Needles::build(&[&secret], &[]).err(),
        Some(Code::SecretValueInvalid)
    );
    let short = SecretBytes::new(b"abcd".to_vec());
    let (_, warnings) = Needles::build(&[&short], &[]).unwrap();
    assert_eq!(warnings, [Warning::ShortSecret]);
}

async fn echo_world(handler: support::Handler) -> (Arc<Net>, Pki, Server) {
    let pki = Pki::new();
    let server = Server::start(pki.server(&["api.example.com"], &[b"http/1.1"]), handler).await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    (net, pki, server)
}

/// Runs a bearer call against a server whose answer is built by `handler`.
async fn run(handler: support::Handler, limits: LimitsInput) -> Result<(Vec<u8>, Vec<Flag>), Code> {
    let (net, pki, _server) = echo_world(handler).await;
    let (secret, injection) = (SecretBytes::new(SECRET.to_vec()), Injection::Bearer);
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut request = call("https://api.example.com/", &hosts, &scope);
    request.credential = Some(Credential {
        injection: &injection,
        secret: &secret,
    });
    request.limits = limits.into();
    let mut fetched = broker(&net, &pki)
        .fetch(request)
        .await
        .map_err(|r| r.code)?;
    let mut body = Vec::new();
    while let Some(chunk) = fetched.body.next_chunk().await {
        body.extend_from_slice(&chunk?);
    }
    Ok((body, fetched.flags()))
}

#[tokio::test]
async fn the_echoed_authorization_header_split_across_two_chunks_never_arrives() {
    let echoed = [b"you sent: Bearer ".as_slice(), SECRET].concat();
    for split in 1..echoed.len() {
        let body = echoed.clone();
        let handler: support::Handler = Arc::new(move |request| {
            assert_eq!(
                request.header("authorization").unwrap().as_bytes(),
                &body[10..]
            );
            chunked(200, &[], &[&body[..split], &body[split..]])
        });
        let (out, flags) = run(handler, LimitsInput::default()).await.unwrap();
        assert_eq!(out, b"you sent: Bearer [redacted]", "split {split}");
        assert_eq!(flags, [Flag::UntrustedContent, Flag::Redacted]);
    }
}

#[tokio::test]
async fn encoded_and_compressed_echoes_are_scrubbed() {
    let all = forms(SECRET).join(&b' ');
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&all).unwrap();
    let gzip = gzip.finish().unwrap();
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    zlib.write_all(&all).unwrap();
    let zlib = zlib.finish().unwrap();
    let expected = vec!["[redacted]"; forms(SECRET).len()]
        .join(" ")
        .into_bytes();
    for (encoding, body) in [("identity", all.clone()), ("gzip", gzip), ("deflate", zlib)] {
        let handler: support::Handler = Arc::new(move |_| {
            let (a, b) = body.split_at(body.len() / 2);
            chunked(200, &[("content-encoding", encoding)], &[a, b])
        });
        let (out, _) = run(handler, LimitsInput::default()).await.unwrap();
        assert_eq!(out, expected, "{encoding}");
    }
}

#[tokio::test]
async fn an_encoding_the_broker_cannot_read_is_refused() {
    let handler: support::Handler =
        Arc::new(|_| reply(200, &[("content-encoding", "zstd")], b"opaque"));
    assert_eq!(
        run(handler, LimitsInput::default()).await.err(),
        Some(Code::HostUnreachable)
    );
}

#[tokio::test]
async fn a_body_past_the_cap_is_refused_after_decoding() {
    let big = vec![b'a'; 4096];
    let handler: support::Handler = Arc::new(move |_| reply(200, &[], &big));
    let limits = LimitsInput {
        max_response_bytes: Some(1024),
        ..LimitsInput::default()
    };
    assert_eq!(
        run(handler, limits).await.err(),
        Some(Code::HostResponseTooLarge)
    );

    // A compression bomb: 32 MiB of zeros in a few kilobytes.
    let mut bomb = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    bomb.write_all(&vec![0u8; 32 * 1024 * 1024]).unwrap();
    let bomb = bomb.finish().unwrap();
    let handler: support::Handler =
        Arc::new(move |_| reply(200, &[("content-encoding", "gzip")], &bomb));
    assert_eq!(
        run(handler, LimitsInput::default()).await.err(),
        Some(Code::HostResponseTooLarge)
    );
}

#[tokio::test]
async fn an_idle_body_and_a_late_head_time_out() {
    let (net, pki, _server) = echo_world(Arc::new(|request| {
        if request.target == "/late" {
            return [vec![Vec::new()], reply(200, &[], b"late")].concat();
        }
        // The head and the first chunk go out in one write, so the 150 ms idle bound times only
        // the pause before the second: a stalled test thread cannot see the first chunk late.
        let mut parts = chunked(200, &[], &[b"first", b"second"]);
        let first = parts.remove(1);
        parts[0].extend(first);
        parts.insert(1, Vec::new());
        parts
    }))
    .await;
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut request = call("https://api.example.com/idle", &hosts, &scope);
    request.limits = LimitsInput {
        idle_ms: Some(150),
        ..LimitsInput::default()
    }
    .into();
    let mut fetched = broker(&net, &pki).fetch(request).await.unwrap();
    assert_eq!(
        fetched.body.next_chunk().await.unwrap().unwrap().as_ref(),
        b"first"
    );
    assert_eq!(
        fetched.body.next_chunk().await.unwrap(),
        Err(Code::HostTimeout)
    );
    assert!(fetched.body.next_chunk().await.is_none());

    let mut late = call("https://api.example.com/late", &hosts, &scope);
    late.limits = LimitsInput {
        deadline_ms: Some(300),
        ..LimitsInput::default()
    }
    .into();
    assert_eq!(
        broker(&net, &pki).fetch(late).await.err().map(|r| r.code),
        Some(Code::HostTimeout)
    );
}
