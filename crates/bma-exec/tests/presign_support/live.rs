//! The live store of the `s3_presign` tests: found from the environment ([`store`]), reached
//! over TLS the test terminates ([`front`]), and spoken to only through `bma-broker` ([`send`]).

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::SystemTime;

use bma_broker::{
    Binding, BoundUrl, Call, Credential, HostPattern, Injection, Limits, Scope, SecretBytes,
};
use bma_exec::ExecResult;
use bma_exec::presign_message::PresignResult;
use bma_resolve::Clock;
use bytes::Bytes;
use http::Method;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use super::{
    HOST, REGION, World, aws_value, link, presign_request, run, s3_fields, sealed_s3, unix_now,
    world,
};
use crate::exec_support::item_id;
use crate::support::{BOUND_IP, Net, Pki, broker};

/// The live store, from the environment, or `None` (skip).
pub struct Store {
    pub plain: SocketAddr,
    pub key_id: String,
    pub secret: String,
}

pub fn store() -> Option<Store> {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let found = (|| {
        let url = var("BMA_TEST_S3_URL")?;
        let plain = url
            .strip_prefix("http://")?
            .trim_end_matches('/')
            .parse()
            .ok()?;
        Some(Store {
            plain,
            key_id: var("BMA_TEST_S3_ACCESS_KEY")?,
            secret: var("BMA_TEST_S3_SECRET_KEY")?,
        })
    })();
    if found.is_none() {
        assert!(
            std::env::var("BMA_TEST_S3_REQUIRED").as_deref() != Ok("1"),
            "BMA_TEST_S3_URL, _ACCESS_KEY or _SECRET_KEY is not set and BMA_TEST_S3_REQUIRED=1"
        );
        eprintln!("skipped: BMA_TEST_S3_URL is not set (an S3 compatible server over http)");
    }
    found
}

/// TLS for [`HOST`] on loopback, each connection's bytes pumped to `plain` unchanged (the
/// `Host` header the link signs arrives as sent). Routed from [`BOUND_IP`] on `net`.
pub async fn front(net: &Net, pki: &Pki, plain: SocketAddr) {
    let acceptor = TlsAcceptor::from(pki.server(&[HOST], &[b"http/1.1"]));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    net.answer(HOST, &[&[BOUND_IP]])
        .route(BOUND_IP, listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let (Ok(mut tls), Ok(mut back)) =
                    (acceptor.accept(tcp).await, TcpStream::connect(plain).await)
                else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut back).await;
            });
        }
    });
}

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A bucket name no other test of this run uses.
pub fn bucket() -> String {
    format!(
        "bma-{}-{}-{}",
        std::process::id(),
        unix_now() % 100_000,
        NEXT.fetch_add(1, Ordering::SeqCst)
    )
}

/// One request to the store through the broker: `url` as given (a link), `headers`, `body`,
/// signed with the root keys (`aws_sigv4`) when `store` is given. Answers status and body.
pub async fn send(
    world: &World,
    store: Option<&Store>,
    method: Method,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> (u16, Vec<u8>) {
    let hosts = Binding::new(vec![HostPattern::parse(HOST).unwrap()], vec![], false);
    let scope = Scope::default();
    let secret = store.map(|s| SecretBytes::new(aws_value(&s.key_id, &s.secret)));
    let inject = Injection::AwsSigv4 {
        region: REGION.into(),
        service: "s3".into(),
    };
    let call = Call {
        method,
        url: BoundUrl::parse(url).unwrap(),
        headers: headers.to_vec(),
        body: Bytes::copy_from_slice(body),
        binding: &hosts,
        scope: &scope,
        credential: secret.as_ref().map(|secret| Credential {
            injection: &inject,
            secret,
        }),
        approval: false,
        plan: None,
        gate_matched: false,
        limits: Limits::default(),
        session_tainted: false,
        time: SystemTime::now(),
    };
    let fetched = broker(&world.net, &world.pki).fetch(call).await.unwrap();
    let status = fetched.status;
    let body = fetched.body.collect().await.unwrap();
    (status, body.to_vec())
}

/// Makes `bucket` on the store with the root keys (signed by the broker's `aws_sigv4`).
pub async fn make_bucket(world: &World, store: &Store, bucket: &str) {
    let url = format!("https://{HOST}/{bucket}");
    let (status, body) = send(world, Some(store), Method::PUT, &url, &[], b"").await;
    assert!(
        status == 200 || status == 409,
        "make bucket: {status} {}",
        String::from_utf8_lossy(&body)
    );
}

/// The live world: [`world`] on `clock`, the front routed, a fresh bucket made.
pub async fn live(
    store: &Store,
    clock: Arc<dyn Clock + Send + Sync>,
    refuse_delete: bool,
) -> (World, String) {
    let world = world(clock, refuse_delete);
    front(&world.net, &world.pki, store.plain).await;
    let bucket = bucket();
    make_bucket(&world, store, &bucket).await;
    (world, bucket)
}

/// A link for `kind` on the live store's `bucket`, signed by `world` with the store's keys.
pub async fn sign_live(world: &World, store: &Store, bucket: &str, kind: Value) -> ExecResult {
    let item = sealed_s3(item_id(1), &store.key_id, &store.secret, &[HOST], "s3");
    let now = world.clock_now.now();
    run(world, &presign_request(now, s3_fields(bucket), item, kind)).await
}

/// A `PUT` link for `key` of `length` bytes of `content_type`, five minutes.
pub async fn put_url(
    world: &World,
    store: &Store,
    bucket: &str,
    key: &str,
    content_type: &str,
    length: usize,
) -> PresignResult {
    let kind = json!({
        "method": "PUT", "bucket": bucket, "key": key, "minutes": 5,
        "content_type": content_type, "content_length": length
    });
    link(&sign_live(world, store, bucket, kind).await).clone()
}

/// A `GET` link for `key`, five minutes.
pub async fn get_url(world: &World, store: &Store, bucket: &str, key: &str) -> PresignResult {
    let kind = json!({ "method": "GET", "bucket": bucket, "key": key, "minutes": 5 });
    link(&sign_live(world, store, bucket, kind).await).clone()
}
