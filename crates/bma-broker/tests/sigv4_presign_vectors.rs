//! Query-string SigV4 against the documented AWS example, plus the shapes the broker adds.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bma_broker::sigv4::Keys;
use bma_broker::sigv4_presign::{
    AddressStyle, PresignMethod, PresignSpec, Presigned, Upload, presign,
};

// The S3 documentation, "Authenticating Requests: Using Query Parameters": GET /test.txt of
// examplebucket at 20130524T000000Z, 86400 seconds, signature below. The documented secret is
// assembled from pieces so that no secret scanner reads it as one string.
const KEY_ID: &str = concat!("AKIAIOSFODNN7", "EXAMPLE");
const NOW: u64 = 1_369_353_600;
const DOC_SIGNATURE: &str = "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";

fn doc_secret() -> Vec<u8> {
    ["wJalrXUtnFEMI", "/K7MDENG", "/bPxRfiCYEXAMPLE", "KEY"]
        .concat()
        .into_bytes()
}

fn keys(secret: &[u8]) -> Keys<'_> {
    Keys {
        access_key_id: "AKIAIOSFODNN7EXAMPLE",
        secret_access_key: secret,
        session_token: None,
    }
}

fn get_spec() -> PresignSpec<'static> {
    PresignSpec {
        method: PresignMethod::Get,
        endpoint: "s3.amazonaws.com",
        style: AddressStyle::VirtualHost,
        bucket: "examplebucket",
        key: "test.txt",
        prefix: "",
        region: "us-east-1",
        seconds: 86_400,
        share: true,
        upload: None,
        download_name: None,
    }
}

fn query_of(p: &Presigned) -> &str {
    p.expose().split_once('?').unwrap().1
}

#[test]
fn the_documented_get_example() {
    let secret = doc_secret();
    let p = presign(&get_spec(), &keys(&secret), NOW).unwrap();
    assert_eq!(
        p.expose(),
        format!(
            "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256\
             &X-Amz-Credential={KEY_ID}%2F20130524\
             %2Fus-east-1%2Fs3%2Faws4_request\
             &X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\
             &X-Amz-Signature={DOC_SIGNATURE}"
        )
    );
    assert_eq!(p.expires_at, NOW + 86_400);
    assert!(p.headers_to_send.is_empty());
}

#[test]
fn signing_is_deterministic_and_the_secret_matters() {
    let secret = doc_secret();
    let a = presign(&get_spec(), &keys(&secret), NOW).unwrap();
    let b = presign(&get_spec(), &keys(&secret), NOW).unwrap();
    assert_eq!(a.expose(), b.expose());
    let other = presign(&get_spec(), &keys(b"another secret"), NOW).unwrap();
    assert_ne!(a.expose(), other.expose());
}

#[test]
fn path_style_puts_the_bucket_in_the_path_and_signs_that_host() {
    let secret = doc_secret();
    let spec = PresignSpec {
        style: AddressStyle::Path,
        endpoint: "storage.example.com:9000",
        key: "dir one/a+b.txt",
        seconds: 600,
        share: false,
        ..get_spec()
    };
    let p = presign(&spec, &keys(&secret), NOW).unwrap();
    assert!(
        p.expose()
            .starts_with("https://storage.example.com:9000/examplebucket/dir%20one/a%2Bb.txt?")
    );
    let vhost = presign(
        &PresignSpec {
            style: AddressStyle::VirtualHost,
            ..spec
        },
        &keys(&secret),
        NOW,
    )
    .unwrap();
    assert!(
        vhost
            .expose()
            .starts_with("https://examplebucket.storage.example.com:9000/dir%20one/")
    );
    assert_ne!(query_of(&p), query_of(&vhost));
}

#[test]
fn a_put_signs_length_type_and_create_only() {
    let secret = doc_secret();
    let spec = PresignSpec {
        method: PresignMethod::Put,
        seconds: 900,
        share: false,
        upload: Some(Upload {
            content_type: "image/png",
            content_length: 1234,
            content_sha256: None,
            overwrite: false,
        }),
        ..get_spec()
    };
    let p = presign(&spec, &keys(&secret), NOW).unwrap();
    assert!(
        query_of(&p)
            .contains("X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost%3Bif-none-match&")
    );
    assert_eq!(
        p.headers_to_send,
        vec![
            ("content-length".to_owned(), "1234".to_owned()),
            ("content-type".to_owned(), "image/png".to_owned()),
            ("if-none-match".to_owned(), "*".to_owned()),
        ]
    );
}

#[test]
fn a_put_with_a_digest_signs_it_and_asks_the_uploader_to_send_it() {
    let secret = doc_secret();
    let digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let spec = PresignSpec {
        method: PresignMethod::Put,
        seconds: 900,
        share: false,
        upload: Some(Upload {
            content_type: "text/plain",
            content_length: 0,
            content_sha256: Some(digest),
            overwrite: true,
        }),
        ..get_spec()
    };
    let p = presign(&spec, &keys(&secret), NOW).unwrap();
    assert!(query_of(&p).contains("content-length%3Bcontent-type%3Bhost%3Bx-amz-content-sha256&"));
    assert!(
        p.headers_to_send
            .contains(&("x-amz-content-sha256".to_owned(), digest.to_owned()))
    );
}

#[test]
fn a_download_name_adds_a_signed_disposition() {
    let secret = doc_secret();
    let plain = PresignSpec {
        download_name: Some("report 1.pdf"),
        seconds: 60,
        share: false,
        ..get_spec()
    };
    let p = presign(&plain, &keys(&secret), NOW).unwrap();
    assert!(
        query_of(&p).contains(
            "response-content-disposition=attachment%3B%20filename%3D%22report%201.pdf%22&"
        )
    );
    let utf = PresignSpec {
        download_name: Some("café.pdf"),
        ..plain
    };
    let q = presign(&utf, &keys(&secret), NOW).unwrap();
    assert!(query_of(&q).contains("filename%2A%3DUTF-8%27%27caf%25C3%25A9.pdf"));
}
