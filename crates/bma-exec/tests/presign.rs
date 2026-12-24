//! The `s3_presign` kind (104/28) through the executor: the documented AWS presign vector, the
//! gate's view of a link, every refusal that comes before signing, nothing dialled, the link
//! absent from logs and from every fact meant for audit, and (against a live S3 compatible
//! server, `presign_support::live`) a link that works for its object and method only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;
mod presign_support;

use std::sync::Arc;

use bma_broker::SafeFields;
use bma_vault::Injection;
use exec_support::{item_id, sealed_value};
use http::Method;
use presign_support::cases::{
    BUCKET, Captured, NOW, before_signing, doc_secret, fake_item, kind, upload,
};
use presign_support::live::{get_url, live, put_url, send, store};
use presign_support::{
    Fixed, HOST, PREFIX, Shifted, World, aws_value, code, link, presign_request, run, s3_fields,
    world,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const DOC_NOW: u64 = 1_369_353_600;
async fn offline(world: &World, kind: Value) -> bma_exec::ExecResult {
    let request = presign_request(NOW, s3_fields(BUCKET), fake_item(&[HOST]), kind);
    run(world, &request).await
}

#[tokio::test]
async fn the_documented_aws_example_through_the_exec_kind() {
    let world = world(Arc::new(Fixed(DOC_NOW)), false);
    let item = sealed_value(
        item_id(1),
        &aws_value(concat!("AKIAIOSFODNN7", "EXAMPLE"), &doc_secret()),
        &["examplebucket.s3.amazonaws.com"],
        Injection::AwsSigv4 {
            region: "us-east-1".into(),
            service: "s3".into(),
        },
    );
    let s3 = json!({
        "endpoint": "s3.amazonaws.com", "bucket": "examplebucket", "path_style": false,
        "create_only_enforced": false, "share_links": true
    });
    let asked = json!({
        "method": "GET", "bucket": "examplebucket", "key": "test.txt", "minutes": 1440,
        "share": true
    });
    let result = run(&world, &presign_request(DOC_NOW, s3, item, asked)).await;
    let signed = link(&result);
    assert_eq!(
        signed.url,
        concat!(
            "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "&X-Amz-Credential=AKIAIOSFODNN7",
            "EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request",
            "&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host",
            "&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835",
            "f995330da4c265957d157751f604d404"
        )
    );
    assert!(signed.sensitive_url);
    assert_eq!(signed.expires_at, DOC_NOW + 86_400);
    assert!(signed.headers_to_send.is_empty());
    assert_eq!(signed.audit.bucket, "examplebucket");
    assert_eq!(
        signed.audit.key_sha256,
        hex::encode(Sha256::digest(b"test.txt"))
    );
    assert_eq!(
        (signed.audit.method.as_str(), signed.audit.minutes),
        ("GET", 1440)
    );
    assert!(result.request_hash.is_some());
    // Nothing was looked up or dialled.
    assert_eq!(
        world.net.lookups.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert!(world.net.dialed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_gate_sees_the_object_url_and_an_overwrite_as_destroying_data() {
    let world = world(Arc::new(Fixed(NOW)), false);
    let key = format!("{PREFIX}report.txt");
    let created = offline(&world, upload(&key, false)).await;
    let headers = &link(&created).headers_to_send;
    assert!(headers.contains(&("if-none-match".into(), "*".into())));
    let replaced = offline(&world, upload(&key, true)).await;
    assert!(
        !link(&replaced)
            .headers_to_send
            .iter()
            .any(|(n, _)| n == "if-none-match")
    );
    assert!(link(&replaced).audit.overwrite);
    offline(&world, kind("HEAD", &key)).await;
    let seen = world.gate.seen.lock().unwrap().clone();
    let url = format!("https://{HOST}/{BUCKET}/{key}?X-Amz-Expires=600");
    let sized = format!("{url}&content-length=5");
    let effects: Vec<_> = seen
        .iter()
        .map(|s| (s.method.as_str(), s.effect.as_str()))
        .collect();
    assert_eq!(
        effects,
        [("PUT", "write"), ("PUT", "delete"), ("HEAD", "read")]
    );
    let urls: Vec<_> = seen.iter().map(|s| s.url.as_str()).collect();
    assert_eq!(urls, [&sized, &sized, &url]);
    // The same request hash twice only for the same call: create and replace differ.
    assert_ne!(created.request_hash, replaced.request_hash);
}

/// An approval binds the request hash: one given for a short link must not release a long one.
#[tokio::test]
async fn the_request_hash_names_the_links_lifetime() {
    let world = world(Arc::new(Fixed(NOW)), false);
    let hash_for = async |minutes: u64| {
        let mut asked = kind("GET", &format!("{PREFIX}report.txt"));
        asked["minutes"] = json!(minutes);
        let result = offline(&world, asked).await;
        link(&result);
        result.request_hash.unwrap()
    };
    let ten = hash_for(10).await;
    assert_eq!(ten, hash_for(10).await);
    assert_ne!(ten, hash_for(60).await);
}

/// The size too, which the header digest leaves out as the transport's own.
#[tokio::test]
async fn the_request_hash_names_an_uploads_size() {
    let world = world(Arc::new(Fixed(NOW)), false);
    let asked = async |length: u64| {
        let mut asked = upload(&format!("{PREFIX}report.txt"), false);
        asked["content_length"] = json!(length);
        let result = offline(&world, asked).await;
        link(&result);
        result.request_hash.unwrap()
    };
    let five = asked(5).await;
    assert_eq!(five, asked(5).await);
    assert_ne!(five, asked(5_000_000).await);
    let seen = world.gate.seen.lock().unwrap()[0].url.clone();
    assert!(
        seen.ends_with("?X-Amz-Expires=600&content-length=5"),
        "{seen}"
    );
}

#[tokio::test]
async fn an_overwrite_the_gate_refuses_gets_no_url() {
    let world = world(Arc::new(Fixed(NOW)), true);
    let result = offline(&world, upload(&format!("{PREFIX}a.txt"), true)).await;
    assert_eq!(code(&result), "X_HELPER_APPROVAL_REFUSED");
    assert!(result.presign.is_none());
    assert!(result.request_hash.is_some());
    // A create-only upload still passes the same gate.
    let created = offline(&world, upload(&format!("{PREFIX}a.txt"), false)).await;
    link(&created);
}

/// Each case: the request, edited, and the code it must get with the gate never asked.
#[tokio::test]
async fn refusals_come_before_the_gate_and_before_signing() {
    for (name, request, expected) in before_signing() {
        let world = world(Arc::new(Fixed(NOW)), false);
        let result = run(&world, &request).await;
        assert_eq!(
            result.code.map(|c| c.as_str()),
            Some(expected),
            "{name}: {result:?}"
        );
        assert!(result.presign.is_none(), "{name}");
        assert!(
            world.gate.seen.lock().unwrap().is_empty(),
            "{name}: the gate was asked"
        );
        assert!(
            world.net.dialed.lock().unwrap().is_empty(),
            "{name}: dialled"
        );
    }
}

#[tokio::test]
async fn the_link_is_absent_from_logs_debug_and_every_audit_fact() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .fmt_fields(SafeFields)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let world = world(Arc::new(Fixed(NOW)), false);
    let result = offline(&world, upload(&format!("{PREFIX}secret-name.txt"), false)).await;
    let signed = link(&result).clone();
    let signature = signed
        .url
        .rsplit_once("X-Amz-Signature=")
        .unwrap()
        .1
        .to_owned();
    assert_eq!(signature.len(), 64);
    let mut facts = serde_json::to_string(&signed.audit).unwrap();
    facts.push_str(&serde_json::to_string(&result.meta).unwrap());
    facts.push_str(&format!("{result:?}"));
    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    for (place, text) in [("logs", &logs), ("audit, meta and Debug", &facts)] {
        assert!(!text.contains(&signature), "the signature is in {place}");
        assert!(!text.contains("X-Amz-"), "the link is in {place}");
        assert!(!text.contains("secret-name"), "the key is in {place}");
    }
}

/// A link works against the live store for its object and its method, and for nothing else.
#[tokio::test]
async fn a_link_works_for_the_signed_object_and_method_only() {
    let Some(store) = store() else { return };
    let (world, bucket) = live(&store, Arc::new(Shifted(0)), false).await;
    let key = format!("{PREFIX}hello.txt");
    let up = put_url(&world, &store, &bucket, &key, "text/plain", 5).await;
    let (status, body) = send(
        &world,
        None,
        Method::PUT,
        &up.url,
        &up.headers_to_send,
        b"hello",
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let down = get_url(&world, &store, &bucket, &key).await;
    let (status, body) = send(&world, None, Method::GET, &down.url, &[], b"").await;
    assert_eq!((status, body.as_slice()), (200, b"hello".as_slice()));
    // Another method on the same link, and the same link on another object.
    let (status, _) = send(&world, None, Method::HEAD, &down.url, &[], b"").await;
    assert_eq!(status, 403);
    let other = down.url.replace("hello.txt", "other.txt");
    let (status, _) = send(&world, None, Method::GET, &other, &[], b"").await;
    assert_eq!(status, 403);
}

/// Whoever holds an upload link sends the headers. An `x-amz-` header the link does not sign
/// changes what the store does with a `PUT`: `x-amz-copy-source` makes it a copy of another
/// object the key can read. The store must refuse one.
#[tokio::test]
async fn a_header_the_link_does_not_sign_copies_no_other_object() {
    let Some(store) = store() else { return };
    let (world, bucket) = live(&store, Arc::new(Shifted(0)), false).await;
    let other = "private/other.txt";
    let url = format!("https://{HOST}/{bucket}/{other}");
    let (status, _) = send(&world, Some(&store), Method::PUT, &url, &[], b"other").await;
    assert_eq!(status, 200);
    // The store does copy for the key's own signature: the header arrives and means that.
    let copy = |source: &str| vec![("x-amz-copy-source".to_owned(), source.to_owned())];
    let source = format!("/{bucket}/{other}");
    let url = format!("https://{HOST}/{bucket}/{PREFIX}control.txt");
    let (status, answer) = send(&world, Some(&store), Method::PUT, &url, &copy(&source), b"").await;
    let answer = String::from_utf8_lossy(&answer).into_owned();
    assert!(
        status == 200 && answer.contains("CopyObjectResult"),
        "{status} {answer}"
    );
    let sources = [format!("/{bucket}/{other}"), format!("{bucket}/{other}")];
    for (n, source) in sources.into_iter().enumerate() {
        let key = format!("{PREFIX}copied-{n}.txt");
        let up = put_url(&world, &store, &bucket, &key, "text/plain", 5).await;
        for body in [&b"hello"[..], b""] {
            let mut headers = up.headers_to_send.clone();
            headers.extend(copy(&source));
            let (status, answer) = send(&world, None, Method::PUT, &up.url, &headers, body).await;
            let answer = String::from_utf8_lossy(&answer).into_owned();
            assert_eq!(status, 403, "{answer}");
            let down = get_url(&world, &store, &bucket, &key).await;
            let (found, _) = send(&world, None, Method::GET, &down.url, &[], b"").await;
            assert_eq!(found, 404, "the refused upload left an object");
        }
    }
}
