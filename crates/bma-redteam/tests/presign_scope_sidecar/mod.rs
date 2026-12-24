//! The rows of `presign_scope` that need no store: through a real sidecar replica, with the
//! secret managed. Sealed with the signed gate `destroy_data`, no link is given without a proof,
//! one that reads included, and the proof names the file name a download is saved under
//! (`bma_sidecar::gate_rules`). A key outside the prefix, `..`, another connection's bucket and 8
//! days are refused before signing; and the links it does sign are in no log line, metric or
//! audit fact.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use bma_broker::SafeFields;
use bma_redteam::testing::{
    Approver, Sidecar, TwoReplicas, address, context_of, managed_item, plain, proof_of,
};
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
    /// The call that asks for the link `kind`.
    fn call(&self, kind: Value) -> Value {
        let item = managed_item(self.at, &self.envelope);
        let mut request = presign_request(self.two.now(), s3_fields(BUCKET), item, kind);
        request["org"] = json!(self.at.org);
        request
    }

    async fn ask(&self, on: &Sidecar, kind: Value) -> Value {
        on.exec(&self.call(kind)).await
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

/// The proof a person gives for the link `call` asks for, on the canonical request the app shows:
/// the object's address, the lifetime, and the name a download is saved under.
fn link_proof(call: &Value, download_query: &str) -> Value {
    let key = call["request"]["key"].as_str().unwrap();
    let url = format!("https://{HOST}/{BUCKET}/{key}?X-Amz-Expires=600{download_query}");
    let context = context_of(call, None);
    let canonical = bma_canon::http_request(&context, "GET", &url, &[], b"").unwrap();
    proof_of(&Approver::new(4), &canonical)
}

#[tokio::test]
async fn no_link_is_given_without_a_proof_under_a_sealed_gate() {
    let world = managed(&["destroy_data"]).await;
    let key = format!("{PREFIX}a.txt");
    // A read too: whoever holds the link reads the object, after a revoke as before it.
    for asked in [put(&key, true), put(&key, false), get(&key)] {
        let refused = world.ask(&world.two.a, asked).await;
        assert_eq!(refused["code"], "X_HELPER_APPROVAL_REFUSED", "{refused}");
        assert!(refused.get("presign").is_none(), "{refused}");
    }
    let mut approved = world.call(get(&key));
    approved["approval"] = link_proof(&approved, "");
    let answer = world.two.b.exec(&approved).await;
    assert_eq!(answer["status"], "ok", "{answer}");
    assert_eq!(answer["presign"]["sensitive_url"], true);
}

#[tokio::test]
async fn an_approval_of_a_link_names_the_file_it_is_saved_as() {
    let world = managed(&["destroy_data"]).await;
    let mut asked = get(&format!("{PREFIX}a.txt"));
    asked["download_name"] = json!("invoice.pdf");
    let shown = "&response-content-disposition=attachment%3B%20filename%3D%22invoice.pdf%22";
    // Approved as a plain link, or under another name: refused.
    for other in ["", &shown.replace("invoice", "setup")] {
        let mut call = world.call(asked.clone());
        call["approval"] = link_proof(&call, other);
        let refused = world.two.a.exec(&call).await;
        assert_eq!(refused["code"], "X_HELPER_APPROVAL_REFUSED", "{refused}");
        assert_eq!(refused["cause"], "hash_mismatch", "{refused}");
    }
    let mut call = world.call(asked);
    call["approval"] = link_proof(&call, shown);
    let answer = world.two.a.exec(&call).await;
    assert_eq!(answer["status"], "ok", "{answer}");
}

#[tokio::test]
async fn an_approval_of_an_upload_names_its_size() {
    let world = managed(&["destroy_data"]).await;
    let key = format!("{PREFIX}a.txt");
    let proof = |call: &Value, size: u64| {
        let url = format!("https://{HOST}/{BUCKET}/{key}?X-Amz-Expires=600&content-length={size}");
        let headers = [("content-type", "text/plain"), ("if-none-match", "*")];
        let context = context_of(call, None);
        let canonical = bma_canon::http_request(&context, "PUT", &url, &headers, b"").unwrap();
        proof_of(&Approver::new(4), &canonical)
    };
    let mut larger = world.call(put(&key, false));
    larger["request"]["content_length"] = json!(5_000_000);
    larger["approval"] = proof(&larger, 5);
    let refused = world.two.a.exec(&larger).await;
    assert_eq!(refused["cause"], "hash_mismatch", "{refused}");
    let mut call = world.call(put(&key, false));
    call["approval"] = proof(&call, 5);
    let answer = world.two.a.exec(&call).await;
    assert_eq!(answer["status"], "ok", "{answer}");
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
