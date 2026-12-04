//! The upload and download-name limits of 104/28 step 2, and the rules around them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bma_broker::sigv4::Keys;
use bma_broker::sigv4_presign::{
    AddressStyle, MAX_PUT_BYTES, PresignMethod, PresignSpec, Upload, presign,
};
use bma_types::Code;

const NOW: u64 = 1_369_353_600;

fn get() -> PresignSpec<'static> {
    PresignSpec {
        method: PresignMethod::Get,
        endpoint: "storage.example.com",
        style: AddressStyle::Path,
        bucket: "files",
        key: "uploads/a.txt",
        prefix: "uploads/",
        region: "us-east-1",
        seconds: 600,
        share: false,
        upload: None,
        download_name: None,
    }
}

fn put(overwrite: bool, length: u64, content_type: &'static str) -> PresignSpec<'static> {
    PresignSpec {
        method: PresignMethod::Put,
        upload: Some(Upload {
            content_type,
            content_length: length,
            content_sha256: None,
            overwrite,
        }),
        ..get()
    }
}

fn code(spec: &PresignSpec<'_>) -> Option<Code> {
    let keys = Keys {
        access_key_id: "AKIDEXAMPLE",
        secret_access_key: b"fake secret",
        session_token: None,
    };
    presign(spec, &keys, NOW).err().map(|r| r.code)
}

#[test]
fn upload_and_name_refusals() {
    let invalid = Some(Code::BrokerRequestInvalid);
    let cases: Vec<(&str, PresignSpec<'static>, Option<Code>)> = vec![
        ("put ok", put(false, 10, "text/plain"), None),
        ("put 5 GiB", put(false, MAX_PUT_BYTES, "text/plain"), None),
        (
            "put over 5 GiB",
            put(false, MAX_PUT_BYTES + 1, "text/plain"),
            invalid,
        ),
        ("put no type", put(false, 1, ""), invalid),
        (
            "put type with parameter",
            put(false, 1, "text/plain; charset=x"),
            invalid,
        ),
        (
            "put without upload",
            PresignSpec {
                method: PresignMethod::Put,
                ..get()
            },
            invalid,
        ),
        (
            "get with upload",
            PresignSpec {
                upload: put(false, 1, "a/b").upload,
                ..get()
            },
            invalid,
        ),
        (
            "name with newline",
            PresignSpec {
                download_name: Some("a\r\nb"),
                ..get()
            },
            invalid,
        ),
        (
            "name with quote",
            PresignSpec {
                download_name: Some("a\"b"),
                ..get()
            },
            invalid,
        ),
        (
            "name with backslash",
            PresignSpec {
                download_name: Some("a\\b"),
                ..get()
            },
            invalid,
        ),
        (
            "name ok",
            PresignSpec {
                download_name: Some("a b.txt"),
                ..get()
            },
            None,
        ),
        (
            "name on put",
            PresignSpec {
                download_name: Some("a"),
                ..put(false, 1, "a/b")
            },
            invalid,
        ),
    ];
    for (name, spec, want) in cases {
        assert_eq!(code(&spec), want, "{name}");
    }
}

#[test]
fn only_get_head_put_parse() {
    assert_eq!(PresignMethod::parse("PUT").unwrap(), PresignMethod::Put);
    assert_eq!(PresignMethod::parse("HEAD").unwrap(), PresignMethod::Head);
    for m in ["DELETE", "POST", "get", "OPTIONS", ""] {
        assert_eq!(
            PresignMethod::parse(m).unwrap_err().code,
            Code::HostMethodNotAllowed,
            "{m}"
        );
    }
}

#[test]
fn a_session_token_is_refused() {
    let keys = Keys {
        access_key_id: "AKIDEXAMPLE",
        secret_access_key: b"fake secret",
        session_token: Some("t"),
    };
    assert_eq!(
        presign(&get(), &keys, NOW).err().unwrap().code,
        Code::BrokerRequestInvalid
    );
}

#[test]
fn overwrite_decides_the_create_only_header() {
    let keys = Keys {
        access_key_id: "AKIDEXAMPLE",
        secret_access_key: b"fake secret",
        session_token: None,
    };
    let create = presign(&put(false, 1, "a/b"), &keys, NOW).unwrap();
    assert!(
        create
            .headers_to_send
            .iter()
            .any(|(n, v)| n == "if-none-match" && v == "*")
    );
    assert!(create.expose().contains("if-none-match"));
    let replace = presign(&put(true, 1, "a/b"), &keys, NOW).unwrap();
    assert!(
        replace
            .headers_to_send
            .iter()
            .all(|(n, _)| n != "if-none-match")
    );
    assert!(!replace.expose().contains("if-none-match"));
}

#[test]
fn debug_never_prints_the_link() {
    let keys = Keys {
        access_key_id: "AKIDEXAMPLE",
        secret_access_key: b"fake secret",
        session_token: None,
    };
    let p = presign(&get(), &keys, NOW).unwrap();
    let url = p.expose().to_owned();
    let signature = url.rsplit('=').next().unwrap().to_owned();
    let shown = format!("{p:?} {:#?}", p.headers_to_send);
    assert!(
        !shown.contains(&signature)
            && !shown.contains("X-Amz")
            && !shown.contains("storage.example.com")
    );
    let refusal = format!(
        "{:?}",
        presign(
            &PresignSpec {
                key: "nope/x",
                ..get()
            },
            &keys,
            NOW
        )
        .unwrap_err()
    );
    assert!(!refusal.contains("fake secret") && !refusal.contains("nope"));
}
