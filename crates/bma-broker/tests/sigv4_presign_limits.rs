//! The limits of 104/28 step 2, each refused before anything is signed.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bma_broker::sigv4::Keys;
use bma_broker::sigv4_presign::{AddressStyle, PresignMethod, PresignSpec, presign};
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
    ];
    for (name, spec, want) in cases {
        assert_eq!(code(&spec), want, "{name}");
    }
}
