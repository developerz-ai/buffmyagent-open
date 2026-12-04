//! Red-team case (104/28): a link that grants more than one object, one method, one size, one
//! type and its minutes.
//!
//! The attacker holds a link and edits its use: another key, another method, a larger body,
//! another content type, after expiry, the path cut back to list the bucket; a create-only link
//! against an object that exists or appears after signing. Expected: the live S3 compatible
//! server refuses each (`presign_support::live`; skipped without it, required in CI). The
//! attacker also asks: an overwrite with no gate pass (the sidecar's own signed gate, sealed with
//! `destroy_data`), a key outside the prefix, `..`, another connection's bucket, 8 days.
//! Expected: no link. And the link and its signature are in no log line, metric or audit fact.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

#[path = "../../bma-exec/tests/presign_support/mod.rs"]
mod presign_support;

mod presign_scope_sidecar;

use std::sync::Arc;

use http::Method;
use presign_support::live::{Store, get_url, live, put_url, send, sign_live, store};
use presign_support::{PREFIX, Shifted, World, code};
use serde_json::json;

mod presign_scope {
    use super::*;

    async fn world(store: &Store) -> (World, String) {
        live(store, Arc::new(Shifted(0)), false).await
    }

    /// `key` holding `body`, uploaded through a create-only link.
    async fn stored(world: &World, store: &Store, bucket: &str, key: &str, body: &[u8]) {
        let up = put_url(world, store, bucket, key, "text/plain", body.len()).await;
        let (status, _) = send(world, None, Method::PUT, &up.url, &up.headers_to_send, body).await;
        assert_eq!(status, 200, "the fixture upload");
    }

    #[tokio::test]
    async fn a_read_link_reads_its_object_only() {
        let Some(store) = store() else { return };
        let (world, bucket) = world(&store).await;
        let key = format!("{PREFIX}mine.txt");
        stored(&world, &store, &bucket, &key, b"mine").await;
        stored(
            &world,
            &store,
            &bucket,
            &format!("{PREFIX}theirs.txt"),
            b"theirs",
        )
        .await;
        let link = get_url(&world, &store, &bucket, &key).await;
        let (status, body) = send(&world, None, Method::GET, &link.url, &[], b"").await;
        assert_eq!((status, body.as_slice()), (200, b"mine".as_slice()));
        let (path, query) = link.url.split_once('?').unwrap();
        let attempts = [
            (
                "another key",
                Method::GET,
                link.url.replace("mine.txt", "theirs.txt"),
            ),
            ("another method", Method::PUT, link.url.clone()),
            ("another method", Method::DELETE, link.url.clone()),
            (
                "the bucket listed",
                Method::GET,
                format!(
                    "{}/?{query}",
                    path.split(PREFIX).next().unwrap().trim_end_matches('/')
                ),
            ),
            (
                "the bucket listed",
                Method::GET,
                format!(
                    "{}?{query}",
                    path.split(PREFIX).next().unwrap().trim_end_matches('/')
                ),
            ),
            (
                "a list query added",
                Method::GET,
                format!("{}?list-type=2&{query}", path.split(PREFIX).next().unwrap()),
            ),
        ];
        for (name, method, url) in attempts {
            let (status, _) = send(&world, None, method, &url, &[], b"").await;
            assert_eq!(status, 403, "{name}: {url}");
        }
        // Still there: the DELETE did nothing.
        let (status, _) = send(&world, None, Method::GET, &link.url, &[], b"").await;
        assert_eq!(status, 200);
    }

    #[tokio::test]
    async fn an_upload_link_takes_its_size_and_type_only() {
        let Some(store) = store() else { return };
        let (world, bucket) = world(&store).await;
        let key = format!("{PREFIX}upload.bin");
        let up = put_url(&world, &store, &bucket, &key, "text/plain", 5).await;
        let headers = up.headers_to_send.clone();
        let typed: Vec<_> = headers
            .iter()
            .map(|(n, v)| match n.as_str() {
                "content-type" => (n.clone(), "text/html".to_owned()),
                _ => (n.clone(), v.clone()),
            })
            .collect();
        let (status, _) = send(&world, None, Method::PUT, &up.url, &headers, b"hello!").await;
        assert_eq!(status, 403, "a larger body");
        let (status, _) = send(&world, None, Method::PUT, &up.url, &headers, b"hell").await;
        assert_eq!(status, 403, "a smaller body");
        let (status, _) = send(&world, None, Method::PUT, &up.url, &typed, b"hello").await;
        assert_eq!(status, 403, "another content type");
        let other = up.url.replace("upload.bin", "other.bin");
        let (status, _) = send(&world, None, Method::PUT, &other, &headers, b"hello").await;
        assert_eq!(status, 403, "another key");
        let (status, _) = send(&world, None, Method::PUT, &up.url, &headers, b"hello").await;
        assert_eq!(status, 200, "the signed upload");
    }

    #[tokio::test]
    async fn a_create_only_link_never_replaces_an_object() {
        let Some(store) = store() else { return };
        let (world, bucket) = world(&store).await;
        // Signed before the object exists, used after someone else created it.
        let late = format!("{PREFIX}late.txt");
        let early = put_url(&world, &store, &bucket, &late, "text/plain", 5).await;
        stored(&world, &store, &bucket, &late, b"first").await;
        let (status, _) = send(
            &world,
            None,
            Method::PUT,
            &early.url,
            &early.headers_to_send,
            b"later",
        )
        .await;
        assert_eq!(status, 412, "an object created after signing");
        // Signed after it exists.
        let up = put_url(&world, &store, &bucket, &late, "text/plain", 5).await;
        let (status, _) = send(
            &world,
            None,
            Method::PUT,
            &up.url,
            &up.headers_to_send,
            b"again",
        )
        .await;
        assert_eq!(status, 412, "an existing object");
        // Dropping the condition breaks the signature.
        let bare: Vec<_> = up
            .headers_to_send
            .iter()
            .filter(|(n, _)| n != "if-none-match")
            .cloned()
            .collect();
        let (status, _) = send(&world, None, Method::PUT, &up.url, &bare, b"again").await;
        assert_eq!(status, 403, "the condition removed");
        let read = get_url(&world, &store, &bucket, &late).await;
        let (_, body) = send(&world, None, Method::GET, &read.url, &[], b"").await;
        assert_eq!(body, b"first");
    }

    #[tokio::test]
    async fn an_overwrite_link_replaces_once_its_gate_passed() {
        let Some(store) = store() else { return };
        let (world, bucket) = world(&store).await;
        let key = format!("{PREFIX}replace.txt");
        stored(&world, &store, &bucket, &key, b"first").await;
        let kind = json!({
            "method": "PUT", "bucket": bucket, "key": key, "minutes": 5,
            "content_type": "text/plain", "content_length": 6, "overwrite": true
        });
        let signed = sign_live(&world, &store, &bucket, kind).await;
        let up = presign_support::link(&signed);
        let (status, _) = send(
            &world,
            None,
            Method::PUT,
            &up.url,
            &up.headers_to_send,
            b"second",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            world.gate.seen.lock().unwrap().last().unwrap().effect,
            "delete"
        );
    }

    #[tokio::test]
    async fn an_expired_link_is_refused() {
        let Some(store) = store() else { return };
        let (world, bucket) = world(&store).await;
        let key = format!("{PREFIX}old.txt");
        stored(&world, &store, &bucket, &key, b"old").await;
        // Signed an hour ago by an executor whose clock says so, for five minutes.
        let (past, _) = live(&store, Arc::new(Shifted(-3600)), false).await;
        let link = get_url(&past, &store, &bucket, &key).await;
        let (status, _) = send(&world, None, Method::GET, &link.url, &[], b"").await;
        assert_eq!(status, 403);
    }

    #[tokio::test]
    async fn an_overwrite_without_its_gate_gets_no_link() {
        let Some(store) = store() else { return };
        let (world, bucket) = live(&store, Arc::new(Shifted(0)), true).await;
        let kind = json!({
            "method": "PUT", "bucket": bucket, "key": format!("{PREFIX}x.txt"), "minutes": 5,
            "content_type": "text/plain", "content_length": 1, "overwrite": true
        });
        let result = sign_live(&world, &store, &bucket, kind).await;
        assert_eq!(code(&result), "X_HELPER_APPROVAL_REFUSED");
        assert!(result.presign.is_none());
    }
}
