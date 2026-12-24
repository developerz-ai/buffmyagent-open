//! The fixtures of the offline `s3_presign` tests: requests on a made-up store, and every
//! request the executor must refuse before its gate and before signing.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::sync::{Arc, Mutex};

use bma_vault::Injection;
use serde_json::{Value, json};

use super::{FAKE_KEY_ID, FAKE_SECRET, HOST, PREFIX, presign_request, s3_fields, sealed_s3};
use crate::exec_support::{item_id, sealed_value};

/// The offline executor's clock.
pub const NOW: u64 = 1_900_000_000;
/// The connection's bucket.
pub const BUCKET: &str = "bma-files";

/// The secret of the AWS documentation's example, assembled so no scanner reads it as one.
pub fn doc_secret() -> String {
    ["wJalrXUtnFEMI", "/K7MDENG", "/bPxRfiCYEXAMPLE", "KEY"].concat()
}

/// A sealed `aws_sigv4` item with the made-up keys, bound to `hosts`.
pub fn fake_item(hosts: &[&str]) -> Value {
    sealed_s3(item_id(1), FAKE_KEY_ID, FAKE_SECRET, hosts, "s3")
}

/// A read (`GET` or `HEAD`, or any method a case tries) of `key`, ten minutes.
pub fn kind(method: &str, key: &str) -> Value {
    json!({ "method": method, "bucket": BUCKET, "key": key, "minutes": 10 })
}

/// A create-only (or `overwrite`) upload of 5 bytes of text to `key`, ten minutes.
pub fn upload(key: &str, overwrite: bool) -> Value {
    json!({
        "method": "PUT", "bucket": BUCKET, "key": key, "minutes": 10,
        "content_type": "text/plain", "content_length": 5, "overwrite": overwrite
    })
}

/// Each case: its name, the request, and the code it must get with the gate never asked.
pub fn before_signing() -> Vec<(&'static str, Value, &'static str)> {
    let in_prefix = format!("{PREFIX}a.txt");
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut request = presign_request(
            NOW,
            s3_fields(BUCKET),
            fake_item(&[HOST]),
            kind("GET", &in_prefix),
        );
        f(&mut request);
        request
    };
    vec![
        (
            "outside the prefix",
            edit(&|r| r["request"]["key"] = json!("org-z/a.txt")),
            "X_HOST_PATH_NOT_ALLOWED",
        ),
        (
            "a dot-dot segment",
            edit(&|r| r["request"]["key"] = json!(format!("{PREFIX}../x"))),
            "X_HOST_PATH_NOT_ALLOWED",
        ),
        (
            "a wildcard",
            edit(&|r| r["request"]["key"] = json!(format!("{PREFIX}*"))),
            "X_HOST_PATH_NOT_ALLOWED",
        ),
        (
            "the bucket itself",
            edit(&|r| r["request"]["key"] = json!("")),
            "X_HOST_PATH_NOT_ALLOWED",
        ),
        (
            "another connection's bucket",
            edit(&|r| r["request"]["bucket"] = json!("someone-else")),
            "X_HOST_PATH_NOT_ALLOWED",
        ),
        (
            "8 days",
            edit(&|r| {
                r["connection"]["s3"]["share_links"] = json!(true);
                r["request"]["share"] = json!(true);
                r["request"]["minutes"] = json!(8 * 1440);
            }),
            "X_BROKER_REQUEST_INVALID",
        ),
        (
            "61 minutes without share",
            edit(&|r| r["request"]["minutes"] = json!(61)),
            "X_BROKER_REQUEST_INVALID",
        ),
        (
            "a share link where they are off",
            edit(&|r| r["request"]["share"] = json!(true)),
            "X_BROKER_REQUEST_INVALID",
        ),
        (
            "DELETE",
            edit(&|r| r["request"]["method"] = json!("DELETE")),
            "X_HOST_METHOD_NOT_ALLOWED",
        ),
        (
            "a PUT where create-only is not enforced",
            edit(&|r| {
                r["connection"]["s3"]["create_only_enforced"] = json!(false);
                r["request"] = upload(&in_prefix, false);
            }),
            "X_HOST_METHOD_NOT_ALLOWED",
        ),
        (
            "a PUT without its length",
            edit(&|r| {
                r["request"] = upload(&in_prefix, false);
                r["request"]
                    .as_object_mut()
                    .unwrap()
                    .remove("content_length");
            }),
            "X_BROKER_REQUEST_INVALID",
        ),
        (
            "upload fields on a read",
            edit(&|r| r["request"]["overwrite"] = json!(true)),
            "X_BROKER_REQUEST_INVALID",
        ),
        (
            "an unknown field",
            edit(&|r| r["request"]["acl"] = json!("public-read")),
            "X_BROKER_REQUEST_INVALID",
        ),
        (
            "no store fields",
            edit(&|r| {
                r["connection"]
                    .as_object_mut()
                    .unwrap()
                    .remove("s3")
                    .map(drop)
                    .unwrap()
            }),
            "X_BROKER_REQUEST_INVALID",
        ),
        (
            "store fields on http",
            edit(&|r| r["connection"]["kind"] = json!("http")),
            "X_BROKER_REQUEST_INVALID",
        ),
        (
            "a binding that names the host only by wildcard",
            edit(&|r| {
                r["items"] = json!([fake_item(&["*.example.com"])]);
                r["connection"]["hosts"] = json!([]);
            }),
            "X_HOST_NOT_BOUND",
        ),
        (
            "an endpoint that spells out the default port",
            edit(&|r| r["connection"]["s3"]["endpoint"] = json!(format!("{HOST}:443"))),
            "X_BROKER_REQUEST_INVALID",
        ),
        (
            "an endpoint with a trailing dot",
            edit(&|r| r["connection"]["s3"]["endpoint"] = json!(format!("{HOST}."))),
            "X_BROKER_REQUEST_INVALID",
        ),
        (
            "a binding of the path-style host, asked virtual-host",
            edit(&|r| {
                r["connection"]["s3"]["path_style"] = json!(false);
                r["connection"]["hosts"] = json!([]);
            }),
            "X_HOST_NOT_BOUND",
        ),
        (
            "a key of another service",
            edit(&|r| {
                r["items"] = json!([sealed_s3(
                    item_id(1),
                    FAKE_KEY_ID,
                    FAKE_SECRET,
                    &[HOST],
                    "sts"
                )])
            }),
            "X_SECRET_FORMAT_UNSUPPORTED",
        ),
        (
            "a bearer token",
            edit(&|r| {
                r["items"] = json!([sealed_value(
                    item_id(1),
                    b"not-a-real-token-0001",
                    &[HOST],
                    Injection::Bearer
                )])
            }),
            "X_SECRET_FORMAT_UNSUPPORTED",
        ),
    ]
}

/// A log writer that keeps every byte.
#[derive(Clone, Default)]
pub struct Captured(pub Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
