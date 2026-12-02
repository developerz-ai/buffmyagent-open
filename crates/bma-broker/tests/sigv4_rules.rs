//! SigV4 signing rules of the broker's own, beside the suite vectors in `sigv4_vectors.rs`: the
//! date comes from the clock argument, and a refusal carries none of its input.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, UNIX_EPOCH};

use bma_broker::sigv4::{self, Keys, Payload, Request};
use bma_types::Code;

const SECRET_ACCESS_KEY: &str = "plain-secret-key-words";

fn keys(token: Option<&'static str>) -> Keys<'static> {
    Keys {
        access_key_id: "PLAINKEYID",
        secret_access_key: SECRET_ACCESS_KEY.as_bytes(),
        session_token: token,
    }
}

fn request<'a>(method: &'a str, path: &'a str, headers: &'a [(String, String)]) -> Request<'a> {
    Request {
        method,
        authority: "api.example.com",
        path,
        query: None,
        headers,
        payload: Payload::for_body(b""),
        region: "us-east-1",
        service: "service",
        time: UNIX_EPOCH + Duration::from_secs(1_440_938_160),
    }
}

fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

fn header<'h>(added: &'h [(String, String)], name: &str) -> Option<&'h str> {
    added
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

#[test]
fn the_date_comes_from_the_clock() {
    let mut req = request("GET", "/", &[]);
    req.time = UNIX_EPOCH + Duration::from_secs(951_825_599); // 2000-02-29T11:59:59Z
    let added = sigv4::sign(&req, &keys(None)).unwrap();
    assert_eq!(header(&added, "x-amz-date"), Some("20000229T115959Z"));
}

#[test]
fn refusals_carry_no_input() {
    let ok = keys(None);
    let tab_secret = Keys {
        secret_access_key: b"secret\tvalue",
        ..keys(None)
    };
    let empty_id = Keys {
        access_key_id: "",
        ..keys(None)
    };
    let bad_token = Keys {
        session_token: Some("tok en"),
        ..keys(None)
    };
    let base = request("GET", "/", &[]);
    let before_epoch = Request {
        time: UNIX_EPOCH - Duration::from_secs(1),
        ..base
    };
    let bad_region = Request {
        region: "us/east",
        ..base
    };
    let bad_service = Request {
        service: "sérvice",
        ..base
    };
    let reserved = headers(&[("X-Amz-Date", "20150830T123600Z")]);
    let duplicate = Request {
        headers: &reserved,
        ..base
    };
    let cases: [(&Request<'_>, &Keys<'_>); 7] = [
        (&base, &tab_secret),
        (&base, &empty_id),
        (&base, &bad_token),
        (&before_epoch, &ok),
        (&bad_region, &ok),
        (&bad_service, &ok),
        (&duplicate, &ok),
    ];
    for (req, k) in cases {
        let code = sigv4::sign(req, k).expect_err("refused");
        assert_eq!(code, Code::SecretFormatUnsupported);
        let shown = format!("{code} {code:?}");
        for input in [
            "secret",
            "value",
            SECRET_ACCESS_KEY,
            "tok en",
            "us/east",
            "sérvice",
        ] {
            assert!(!shown.contains(input), "{shown}");
        }
    }
}
