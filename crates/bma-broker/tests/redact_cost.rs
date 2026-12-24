//! What the redactor costs and which JSON spellings it finds. A secret may be 64 KiB (the largest
//! a seal admits), and its matcher is built on a call path: its memory has to stay a small
//! multiple of the pattern bytes, never the gigabyte a dense automaton takes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use bma_broker::{Needles, Redactor, SecretBytes};

/// A value with every kind of byte the encodings treat differently.
fn large_secret(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-+/=\"\\\n"
                [(state % 71) as usize]
        })
        .collect()
}

#[test]
fn the_matcher_of_a_64_kib_secret_stays_under_a_fixed_budget() {
    let value = large_secret(64 * 1024);
    let secret = SecretBytes::new(value.clone());
    let (needles, _) = Needles::build(&[&secret], &[]).unwrap();
    // Measured: about 26 MiB. A dense automaton over these patterns is over 1 GiB.
    let budget = 48 * 1024 * 1024;
    assert!(
        needles.memory_usage() < budget,
        "{} bytes",
        needles.memory_usage()
    );
    // And it still finds the value, split across chunks.
    let body = [b"head ".as_slice(), &value, b" tail"].concat();
    let mut redactor = Redactor::new(needles);
    let mut out = Vec::new();
    for chunk in body.chunks(4093) {
        out.extend_from_slice(&redactor.push(chunk));
    }
    out.extend_from_slice(&redactor.finish());
    assert_eq!(out, b"head [redacted] tail");
}

/// A hostile host answers one byte per frame. Every push used to scan everything held back
/// (about 6 bytes per byte of the secret), so a body cost its length times that. The work is
/// counted, not timed: a stream costs a small multiple of its own length.
#[test]
fn one_byte_chunks_cost_work_in_proportion_to_the_body() {
    let value = large_secret(64 * 1024);
    let secret = SecretBytes::new(value.clone());
    let (needles, _) = Needles::build(&[&secret], &[]).unwrap();
    let longest = 6 * value.len() as u64;
    let body = [vec![b'a'; 1024 * 1024 - value.len() - 1], value, vec![b'z']].concat();
    let mut redactor = Redactor::new(needles);
    let mut out = Vec::new();
    for (sent, byte) in body.iter().enumerate() {
        out.extend_from_slice(&redactor.push(&[*byte]));
        // An empty frame is free.
        let before = redactor.scanned();
        assert!(redactor.push(&[]).is_empty());
        assert_eq!(redactor.scanned(), before);
        assert!(
            redactor.scanned() <= 3 * (sent as u64 + 1) + 2 * longest,
            "{} bytes scanned after {} pushed",
            redactor.scanned(),
            sent + 1
        );
    }
    out.extend_from_slice(&redactor.finish());
    assert!(redactor.scanned() <= 4 * body.len() as u64 + 2 * longest);
    assert_eq!(out.len(), body.len() - 64 * 1024 + "[redacted]".len());
    assert!(out.ends_with(b"a[redacted]z"));
}

#[test]
fn a_token_sized_secret_costs_under_two_mebibytes() {
    let secret = SecretBytes::new(large_secret(2048));
    let (needles, _) = Needles::build(&[&secret], &[]).unwrap();
    assert!(
        needles.memory_usage() < 2 * 1024 * 1024,
        "{}",
        needles.memory_usage()
    );
}

/// What a JSON serializer writes: only the bytes it must escape, each in its short form.
fn scrubbed(value: &str, echoed: &str) -> String {
    let secret = SecretBytes::new(value.as_bytes().to_vec());
    let (needles, _) = Needles::build(&[&secret], &[]).unwrap();
    needles.scrub_str(echoed).0
}

#[test]
fn a_secret_a_json_serializer_escaped_only_where_it_must_is_scrubbed() {
    for value in [
        "p\"ss\\word",
        "line\none\ttab\r\u{8}\u{c}",
        "ctl\u{1}\u{1f}x",
        "pässword-€",
    ] {
        let echoed = serde_json::to_string(&serde_json::json!({ "echo": value })).unwrap();
        assert_eq!(
            scrubbed(value, &echoed),
            "{\"echo\":\"[redacted]\"}",
            "{value:?}"
        );
    }
}

#[test]
fn the_other_minimal_spellings_are_scrubbed() {
    // A solidus escaped, as some serializers do.
    assert_eq!(
        scrubbed("a/b+c/d==", r#"["a\/b+c\/d=="]"#),
        r#"["[redacted]"]"#
    );
    // Controls without a short form as \u00XX, in either hex case.
    assert_eq!(
        scrubbed("ctl\u{1f}\u{1}end", r"ctl\u001f\u0001end"),
        "[redacted]"
    );
    assert_eq!(
        scrubbed("ctl\u{1f}\u{1}end", r"ctl\u001F\u0001end"),
        "[redacted]"
    );
    // Text outside ASCII as UTF-16 escapes with the rest left as it is, in either hex case.
    let lower = r#"p\"\u00e4ssword\ud83d\ude00"#;
    assert_eq!(lower.len(), 27, "the escapes are in the test's text");
    assert_eq!(scrubbed("p\"ässword😀", lower), "[redacted]");
    let upper = r#"p\"\u00E4ssword\uD83D\uDE00"#;
    assert_eq!(scrubbed("p\"ässword😀", upper), "[redacted]");
}

mod support;

use std::sync::Arc;
use std::time::Duration;

use bma_broker::{Credential, Injection, PreparedScrub, Scope};
use support::{BOUND_IP, Net, Pki, Server, binding, broker, call, reply};

/// One bearer call against a host that echoes `echo`; the body as the caller gets it.
async fn echoed(secret: &SecretBytes, echo: Vec<u8>, scrub: Option<&PreparedScrub>) -> Vec<u8> {
    let pki = Pki::new();
    let handler: support::Handler = Arc::new(move |_| reply(200, &[], &echo));
    let server = Server::start(pki.server(&["api.example.com"], &[b"http/1.1"]), handler).await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    let (hosts, scope, injection) = (
        binding(&["api.example.com"]),
        Scope::default(),
        Injection::Bearer,
    );
    let mut request = call("https://api.example.com/", &hosts, &scope);
    request.credential = Some(Credential {
        injection: &injection,
        secret,
    });
    let broker = broker(&net, &pki);
    let mut fetched = match scrub {
        Some(scrub) => broker.fetch_prepared(request, scrub).await,
        None => broker.fetch(request).await,
    }
    .unwrap();
    let mut body = Vec::new();
    while let Some(chunk) = fetched.body.next_chunk().await {
        body.extend_from_slice(&chunk.unwrap());
    }
    body
}

#[tokio::test]
async fn prepared_needles_scrub_their_credential_and_never_stand_in_for_another() {
    let (ours, other) = (
        SecretBytes::new(b"token-of-this-credential".to_vec()),
        SecretBytes::new(b"token-of-another-one".to_vec()),
    );
    let injection = Injection::Bearer;
    let prepared = PreparedScrub::new(Credential {
        injection: &injection,
        secret: &ours,
    })
    .unwrap();
    let body = echoed(
        &ours,
        b"a token-of-this-credential z".to_vec(),
        Some(&prepared),
    )
    .await;
    assert_eq!(body, b"a [redacted] z");
    // Handed the wrong needles, the call builds its own: the value it sent is still scrubbed.
    let body = echoed(
        &other,
        b"a token-of-another-one z".to_vec(),
        Some(&prepared),
    )
    .await;
    assert_eq!(body, b"a [redacted] z");
}

/// The one blocking thread of the runtime is held: what is built there waits for it, and what is
/// built on the worker does not.
#[test]
fn a_large_secret_is_scrubbed_by_a_matcher_built_off_the_worker() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let value = large_secret(16 * 1024);
    assert!(value.len() > bma_broker::INLINE_BUILD_MAX);
    // No line break: the value has to be a header.
    let value: Vec<u8> = value.into_iter().filter(|byte| *byte != b'\n').collect();
    let echo = [b"<".as_slice(), &value, b">"].concat();
    let (large, small) = (SecretBytes::new(value), SecretBytes::new(vec![b's'; 32]));
    runtime.block_on(async {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let holding = tokio::task::spawn_blocking(move || held.recv());
        assert_eq!(
            echoed(&small, [b's'; 32].to_vec(), None).await,
            b"[redacted]"
        );
        let mut call = std::pin::pin!(echoed(&large, echo, None));
        let early = tokio::time::timeout(Duration::from_secs(1), &mut call).await;
        assert!(
            early.is_err(),
            "answered with no blocking thread to build on"
        );
        release.send(()).unwrap();
        assert_eq!(call.await, b"<[redacted]>");
        holding.await.unwrap().unwrap();
    });
}
