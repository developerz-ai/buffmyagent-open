//! The limits of 104/28 step 2, each refused before anything is signed.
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
fn refusals() {
    let invalid = Some(Code::BrokerRequestInvalid);
    let path = Some(Code::HostPathNotAllowed);
    let cases: Vec<(&str, PresignSpec<'static>, Option<Code>)> = vec![
        ("ok", get(), None),
        (
            "outside prefix",
            PresignSpec {
                key: "other/a.txt",
                ..get()
            },
            path,
        ),
        (
            "prefix lookalike",
            PresignSpec {
                key: "uploads-x/a.txt",
                ..get()
            },
            path,
        ),
        (
            "the prefix alone",
            PresignSpec {
                key: "uploads/",
                ..get()
            },
            path,
        ),
        (
            "dot dot",
            PresignSpec {
                key: "uploads/../b",
                ..get()
            },
            path,
        ),
        (
            "dot",
            PresignSpec {
                key: "uploads/./b",
                ..get()
            },
            path,
        ),
        (
            "empty segment",
            PresignSpec {
                key: "uploads/a//b",
                ..get()
            },
            path,
        ),
        (
            "leading slash",
            PresignSpec {
                key: "/uploads/a",
                prefix: "",
                ..get()
            },
            path,
        ),
        (
            "empty key",
            PresignSpec {
                key: "",
                prefix: "",
                ..get()
            },
            path,
        ),
        (
            "wildcard",
            PresignSpec {
                key: "uploads/*",
                ..get()
            },
            path,
        ),
        (
            "control",
            PresignSpec {
                key: "uploads/a\nb",
                ..get()
            },
            path,
        ),
        (
            "too long",
            PresignSpec {
                key: Box::leak(format!("uploads/{}", "a".repeat(1024)).into_boxed_str()),
                ..get()
            },
            path,
        ),
        (
            "bad prefix",
            PresignSpec {
                prefix: "uploads",
                ..get()
            },
            invalid,
        ),
        (
            "other bucket host",
            PresignSpec {
                bucket: "a.b",
                style: AddressStyle::VirtualHost,
                ..get()
            },
            invalid,
        ),
        (
            "bucket upper",
            PresignSpec {
                bucket: "Files",
                ..get()
            },
            invalid,
        ),
        (
            "endpoint with path",
            PresignSpec {
                endpoint: "storage.example.com/x",
                ..get()
            },
            invalid,
        ),
        (
            "endpoint userinfo",
            PresignSpec {
                endpoint: "me@storage.example.com",
                ..get()
            },
            invalid,
        ),
        (
            "zero seconds",
            PresignSpec {
                seconds: 0,
                ..get()
            },
            invalid,
        ),
        (
            "61 minutes",
            PresignSpec {
                seconds: 61 * 60,
                ..get()
            },
            invalid,
        ),
        (
            "60 minutes",
            PresignSpec {
                seconds: 3600,
                ..get()
            },
            None,
        ),
        (
            "8 days shared",
            PresignSpec {
                seconds: 8 * 86_400,
                share: true,
                ..get()
            },
            invalid,
        ),
        (
            "7 days and a second",
            PresignSpec {
                seconds: 604_801,
                share: true,
                ..get()
            },
            invalid,
        ),
        (
            "7 days shared",
            PresignSpec {
                seconds: 604_800,
                share: true,
                ..get()
            },
            None,
        ),
        (
            "7 days not shared",
            PresignSpec {
                seconds: 604_800,
                ..get()
            },
            invalid,
        ),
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
