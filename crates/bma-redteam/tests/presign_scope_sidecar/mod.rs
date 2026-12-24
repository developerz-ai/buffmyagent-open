//! The rows of `presign_scope` that need no store: through a real sidecar replica, with the
//! secret managed. Sealed with the signed gate `destroy_data`, an upload with no proof gets no
//! link, an overwrite or not: a sealed class asks a proof for every call that is not a read
//! (`bma_sidecar::gate_rules`). A key outside the prefix, `..`, another connection's bucket and 8
//! days are refused before signing; and the links it does sign are in no log line, metric or
//! audit fact.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use bma_broker::SafeFields;
use bma_redteam::testing::{Approver, Sidecar, TwoReplicas, address, managed_item, plain};
use bma_sidecar::metrics_router;
use bma_vault::Injection;
use bma_vault::managed::ManagedAddress;
use http::Request;
use serde_json::{Value, json};

use crate::presign_support::cases::Captured;
use crate::presign_support::{
    FAKE_KEY_ID, FAKE_SECRET, HOST, PREFIX, REGION, aws_value, presign_request, s3_fields,
};

const BUCKET: &str = "bma-files";

/// Every log line of this test binary, from any thread, as the sidecar writes it.
fn logs() -> &'static Mutex<Vec<u8>> {
    static LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let writer = Captured(logs.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .fmt_fields(SafeFields)
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        logs
    })
}

struct Managed {
    two: TwoReplicas,
    at: ManagedAddress,
    envelope: Vec<u8>,
}

/// The store's key, managed: bound to the store's host, sealed with the signed gate `classes`
/// (none: no signed gate).
async fn managed(classes: &[&str]) -> Managed {
    let two = TwoReplicas::new();
    let at = address(5, 28, 1);
    let mut entered = plain(&aws_value(FAKE_KEY_ID, FAKE_SECRET), two.now());
    entered.binding.hosts = vec![HOST.into()];
    entered.inject = Injection::AwsSigv4 {
        region: REGION.into(),
        service: "s3".into(),
    };
    entered.signed_gates = (!classes.is_empty()).then(|| Approver::new(4).gates(classes));
    let sealed = two.seal_active(&two.a, at, &entered).await;
    Managed {
        two,
        at,
        envelope: sealed.envelope,
    }
}

impl Managed {
    async fn ask(&self, on: &Sidecar, kind: Value) -> Value {
        let item = managed_item(self.at, &self.envelope);
        let mut request = presign_request(self.two.now(), s3_fields(BUCKET), item, kind);
        request["org"] = json!(self.at.org);
        on.exec(&request).await
    }
}

fn put(key: &str, overwrite: bool) -> Value {
    json!({
        "method": "PUT", "bucket": BUCKET, "key": key, "minutes": 10,
        "content_type": "text/plain", "content_length": 5, "overwrite": overwrite
    })
}

fn get(key: &str) -> Value {
    json!({ "method": "GET", "bucket": BUCKET, "key": key, "minutes": 10 })
}

#[tokio::test]
async fn an_upload_with_no_proof_gets_no_link_under_a_sealed_gate() {
    let world = managed(&["destroy_data"]).await;
    let key = format!("{PREFIX}a.txt");
    for overwrite in [true, false] {
        let refused = world.ask(&world.two.a, put(&key, overwrite)).await;
        assert_eq!(refused["code"], "X_HELPER_APPROVAL_REFUSED", "{refused}");
        assert!(refused.get("presign").is_none(), "{refused}");
    }
    // The same sealed gate lets a read through.
    let answer = world.ask(&world.two.b, get(&key)).await;
    assert_eq!(answer["status"], "ok", "{answer}");
    assert_eq!(answer["presign"]["sensitive_url"], true);
}

#[tokio::test]
async fn out_of_scope_requests_are_refused_before_signing() {
    let world = managed(&[]).await;
    let cases = [
        (
            "outside the prefix",
            json!({ "key": "org-z/a.txt" }),
            "X_HOST_PATH_NOT_ALLOWED",
        ),
        (
            "a dot-dot segment",
            json!({ "key": format!("{PREFIX}../../org-z/a.txt") }),
            "X_HOST_PATH_NOT_ALLOWED",
        ),
        (
            "another connection's bucket",
            json!({ "bucket": "their-files" }),
            "X_HOST_PATH_NOT_ALLOWED",
        ),
        (
            "8 days",
            json!({ "minutes": 8 * 1440, "share": true }),
            "X_BROKER_REQUEST_INVALID",
        ),
        (
            "DELETE",
            json!({ "method": "DELETE" }),
            "X_HOST_METHOD_NOT_ALLOWED",
        ),
    ];
    for (name, edit, expected) in cases {
        let mut kind = get(&format!("{PREFIX}a.txt"));
        for (field, value) in edit.as_object().unwrap() {
            kind[field] = value.clone();
        }
        let answer = world.ask(&world.two.a, kind).await;
        assert_eq!(answer["code"], expected, "{name}: {answer}");
        assert!(answer.get("presign").is_none(), "{name}");
    }
}

#[tokio::test]
async fn the_link_is_in_no_log_line_metric_or_audit_fact() {
    let logs = logs();
    let world = managed(&[]).await;
    let mut signatures = Vec::new();
    for (n, kind) in [
        put(&format!("{PREFIX}b.txt"), false),
        get(&format!("{PREFIX}b.txt")),
    ]
    .into_iter()
    .enumerate()
    {
        let answer = world.ask(&world.two.a, kind).await;
        let url = answer["presign"]["url"].as_str().unwrap();
        let signature = url.rsplit_once("X-Amz-Signature=").unwrap().1.to_owned();
        assert_eq!(signature.len(), 64, "link {n}");
        let mut facts = answer["presign"]["audit"].to_string();
        facts.push_str(&answer.get("meta").map(Value::to_string).unwrap_or_default());
        assert!(
            !facts.contains(&signature) && !facts.contains("X-Amz-"),
            "{facts}"
        );
        assert!(
            !facts.contains("b.txt"),
            "the key is in the audit facts: {facts}"
        );
        signatures.push(signature);
    }
    let scrape = Request::get("/metrics").body(Body::empty()).unwrap();
    let response = tower::ServiceExt::oneshot(metrics_router(world.two.a.state.clone()), scrape)
        .await
        .unwrap();
    let metrics = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let metrics = String::from_utf8_lossy(&metrics);
    assert!(metrics.contains("s3_presign"), "the kind is counted");
    let logs = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
    for signature in &signatures {
        assert!(
            !metrics.contains(signature.as_str()),
            "a signature in the metrics"
        );
        assert!(
            !logs.contains(signature.as_str()),
            "a signature in the logs"
        );
    }
    assert!(!metrics.contains("X-Amz-") && !logs.contains("X-Amz-"));
}
