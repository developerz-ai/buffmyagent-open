//! SigV4 signing against the AWS signature test suite, plus the broker's own rules.
#![allow(clippy::unwrap_used, clippy::expect_used)]

// The vectors are copied from awslabs/aws-c-auth at commit
// fb4ec3c199bacbb7872853eb4c574dd2de9267a2, directory tests/aws-signing-test-suite/v4/
// (https://github.com/awslabs/aws-c-auth/tree/fb4ec3c199bacbb7872853eb4c574dd2de9267a2/tests/aws-signing-test-suite/v4).
// Each case is that directory's request.txt, context.json, header-canonical-request.txt and
// header-signature.txt. Every case signs at 2015-08-30T12:36:00Z, in us-east-1, for the service
// `service`, with the suite's published example credential below.
//
// The suite writes paths and queries raw (`/example space/`, `/ሴ`) and expects them encoded once.
// The broker hands the signer the wire form, which it encodes again, so passing the raw form here
// exercises the same encoder the suite checks.

use std::time::{Duration, UNIX_EPOCH};

use bma_broker::sigv4::{self, Keys, MAX_SIGNED_PAYLOAD, Payload, Request};

/// The suite's published example credential. The one place it appears in this repository.
const ACCESS_KEY_ID: &str = "AKIDEXAMPLE";
const SECRET_ACCESS_KEY: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
/// get-vanilla-with-session-token's token, a plain hex string.
const SESSION_TOKEN: &str = "6e86291e8372ff2a2260956d9b8aae1d763fbf315fa00fa31553b73ebf194267";
const SUITE_TIME: u64 = 1_440_938_160;
const EMPTY_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn keys(token: Option<&'static str>) -> Keys<'static> {
    Keys {
        access_key_id: ACCESS_KEY_ID,
        secret_access_key: SECRET_ACCESS_KEY.as_bytes(),
        session_token: token,
    }
}

fn request<'a>(
    method: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    headers: &'a [(String, String)],
    body: &'a [u8],
) -> Request<'a> {
    Request {
        method,
        authority: "example.amazonaws.com",
        path,
        query,
        headers,
        payload: Payload::for_body(body),
        region: "us-east-1",
        service: "service",
        time: UNIX_EPOCH + Duration::from_secs(SUITE_TIME),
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

fn authorization(signed_headers: &str, signature: &str) -> String {
    format!(
        "AWS4-HMAC-SHA256 Credential={ACCESS_KEY_ID}/20150830/us-east-1/service/aws4_request, \
         SignedHeaders={signed_headers}, Signature={signature}"
    )
}

/// One suite case signed without `x-amz-content-sha256`, as the suite's `sign_body: false` does.
struct Case {
    name: &'static str,
    method: &'static str,
    path: &'static str,
    query: Option<&'static str>,
    headers: &'static [(&'static str, &'static str)],
    canonical_tail: &'static str,
    signed_headers: &'static str,
    signature: &'static str,
}

const DATE_ONLY: &str = "host:example.amazonaws.com\nx-amz-date:20150830T123600Z\n";

#[rustfmt::skip]
const CASES: &[Case] = &[
    Case { name: "get-vanilla", method: "GET", path: "/", query: None, headers: &[], canonical_tail: "/\n", signed_headers: "host;x-amz-date", signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31" },
    Case { name: "get-vanilla-query-order-key-case", method: "GET", path: "/", query: Some("Param2=value2&Param1=value1"), headers: &[], canonical_tail: "/\nParam1=value1&Param2=value2", signed_headers: "host;x-amz-date", signature: "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500" },
    Case { name: "get-vanilla-query-order-encoded", method: "GET", path: "/", query: Some("Param-3=Value3&Param=Value2&%E1%88%B4=Value1"), headers: &[], canonical_tail: "/\n%E1%88%B4=Value1&Param=Value2&Param-3=Value3", signed_headers: "host;x-amz-date", signature: "371d3713e185cc334048618a97f809c9ffe339c62934c032af5a0e595648fcac" },
    Case { name: "get-vanilla-query-unreserved", method: "GET", path: "/", query: Some("-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz=-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"), headers: &[], canonical_tail: "/\n-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz=-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", signed_headers: "host;x-amz-date", signature: "9c3e54bfcdf0b19771a7f523ee5669cdf59bc7cc0884027167c21bb143a40197" },
    Case { name: "get-vanilla-utf8-query", method: "GET", path: "/", query: Some("ሴ=bar"), headers: &[], canonical_tail: "/\n%E1%88%B4=bar", signed_headers: "host;x-amz-date", signature: "2cdec8eed098649ff3a119c94853b13c643bcf08f8b0a1d91e12c9027818dd04" },
    Case { name: "get-unreserved", method: "GET", path: "/-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", query: None, headers: &[], canonical_tail: "/-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz\n", signed_headers: "host;x-amz-date", signature: "07ef7494c76fa4850883e2b006601f940f8a34d404d0cfa977f52a65bbf5f24f" },
    Case { name: "get-utf8", method: "GET", path: "/ሴ", query: None, headers: &[], canonical_tail: "/%E1%88%B4\n", signed_headers: "host;x-amz-date", signature: "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85" },
    Case { name: "get-space-normalized", method: "GET", path: "/example space/", query: None, headers: &[], canonical_tail: "/example%20space/\n", signed_headers: "host;x-amz-date", signature: "652487583200325589f1fba4c7e578f72c47cb61beeca81406b39ddec1366741" },
    Case { name: "get-relative-normalized", method: "GET", path: "/example/..", query: None, headers: &[], canonical_tail: "/\n", signed_headers: "host;x-amz-date", signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31" },
    Case { name: "get-relative-relative-normalized", method: "GET", path: "/example1/example2/../..", query: None, headers: &[], canonical_tail: "/\n", signed_headers: "host;x-amz-date", signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31" },
    Case { name: "get-slash-dot-slash-normalized", method: "GET", path: "/./", query: None, headers: &[], canonical_tail: "/\n", signed_headers: "host;x-amz-date", signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31" },
    Case { name: "get-slash-pointless-dot-normalized", method: "GET", path: "/./example", query: None, headers: &[], canonical_tail: "/example\n", signed_headers: "host;x-amz-date", signature: "ef75d96142cf21edca26f06005da7988e4f8dc83a165a80865db7089db637ec5" },
    Case { name: "get-slashes-normalized", method: "GET", path: "//example//", query: None, headers: &[], canonical_tail: "/example/\n", signed_headers: "host;x-amz-date", signature: "9a624bd73a37c9a373b5312afbebe7a714a789de108f0bdfe846570885f57e84" },
    Case { name: "get-header-value-trim", method: "GET", path: "/", query: None, headers: &[("my-header1", " value1"), ("my-header2", "\"a   b   c\"")], canonical_tail: "/\n", signed_headers: "host;my-header1;my-header2;x-amz-date", signature: "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736" },
    Case { name: "post-vanilla", method: "POST", path: "/", query: None, headers: &[], canonical_tail: "/\n", signed_headers: "host;x-amz-date", signature: "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b" },
    Case { name: "post-vanilla-empty-query-value", method: "POST", path: "/", query: Some("Param1=value1"), headers: &[], canonical_tail: "/\nParam1=value1", signed_headers: "host;x-amz-date", signature: "28038455d6de14eafc1f9222cf5aa6f1a96197d7deb8263271d420d138af7f11" },
    Case { name: "post-header-key-sort", method: "POST", path: "/", query: None, headers: &[("my-header1", "value1")], canonical_tail: "/\n", signed_headers: "host;my-header1;x-amz-date", signature: "c5410059b04c1ee005303aed430f6e6645f61f4dc9e1461ec8f8916fdf18852c" },
];

#[test]
fn suite_cases_match_their_canonical_request_and_signature() {
    for case in CASES {
        let extra = headers(case.headers);
        let req = request(case.method, case.path, case.query, &extra, b"");
        let signed = sigv4::sign_parts(&req, &keys(None), false).expect(case.name);
        let header_block = match case.name {
            "get-header-value-trim" => {
                "host:example.amazonaws.com\nmy-header1:value1\nmy-header2:\"a b c\"\nx-amz-date:20150830T123600Z\n"
            }
            "post-header-key-sort" => {
                "host:example.amazonaws.com\nmy-header1:value1\nx-amz-date:20150830T123600Z\n"
            }
            _ => DATE_ONLY,
        };
        let expected = format!(
            "{}\n{}\n{header_block}\n{}\n{EMPTY_SHA}",
            case.method, case.canonical_tail, case.signed_headers
        );
        assert_eq!(signed.canonical_request, expected, "{}", case.name);
        let auth = header(&signed.headers, "authorization").expect(case.name);
        assert_eq!(
            auth,
            authorization(case.signed_headers, case.signature),
            "{}",
            case.name
        );
        assert_eq!(
            header(&signed.headers, "x-amz-date"),
            Some("20150830T123600Z")
        );
        assert_eq!(header(&signed.headers, "x-amz-content-sha256"), None);
    }
}

#[test]
fn get_vanilla_string_to_sign_matches() {
    let req = request("GET", "/", None, &[], b"");
    let signed = sigv4::sign_parts(&req, &keys(None), false).unwrap();
    assert_eq!(
        signed.string_to_sign,
        "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n\
         bb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63"
    );
}

#[test]
fn session_token_is_added_and_signed() {
    // get-vanilla-with-session-token.
    let req = request("GET", "/", None, &[], b"");
    let signed = sigv4::sign_parts(&req, &keys(Some(SESSION_TOKEN)), false).unwrap();
    assert!(
        signed
            .canonical_request
            .contains(&format!("\nx-amz-security-token:{SESSION_TOKEN}\n"))
    );
    assert_eq!(
        header(&signed.headers, "x-amz-security-token"),
        Some(SESSION_TOKEN)
    );
    let sig = "07ec1639c89043aa0e3e2de82b96708f198cceab042d4a97044c66dd9f74e7f8";
    let expected = authorization("host;x-amz-date;x-amz-security-token", sig);
    assert_eq!(
        header(&signed.headers, "authorization"),
        Some(expected.as_str())
    );
}

#[test]
fn public_sign_matches_post_x_www_form_urlencoded() {
    // post-x-www-form-urlencoded is the suite's `sign_body: true` case: it signs the payload hash
    // header, as `sign` always does.
    let extra = headers(&[
        ("content-type", "application/x-www-form-urlencoded"),
        ("content-length", "13"),
    ]);
    let req = request("POST", "/", None, &extra, b"Param1=value1");
    let added = sigv4::sign(&req, &keys(None)).unwrap();
    let body_sha = "9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e";
    assert_eq!(header(&added, "x-amz-content-sha256"), Some(body_sha));
    assert_eq!(header(&added, "x-amz-security-token"), None);
    let sig = "d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b";
    let signed_headers = "content-length;content-type;host;x-amz-content-sha256;x-amz-date";
    let expected = authorization(signed_headers, sig);
    assert_eq!(header(&added, "authorization"), Some(expected.as_str()));
    let names: Vec<&str> = added.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        ["x-amz-date", "x-amz-content-sha256", "authorization"]
    );
}

#[test]
fn payload_above_the_limit_is_unsigned() {
    let big = vec![b'a'; MAX_SIGNED_PAYLOAD + 1];
    let edge = vec![b'a'; MAX_SIGNED_PAYLOAD];
    assert!(matches!(Payload::for_body(&big), Payload::Unsigned));
    assert!(matches!(Payload::for_body(&edge), Payload::Bytes(b) if b.len() == MAX_SIGNED_PAYLOAD));
    let req = request("PUT", "/", None, &[], &big);
    let signed = sigv4::sign_parts(&req, &keys(None), true).unwrap();
    assert!(signed.canonical_request.ends_with("\nUNSIGNED-PAYLOAD"));
    assert_eq!(
        header(&signed.headers, "x-amz-content-sha256"),
        Some("UNSIGNED-PAYLOAD")
    );
}

#[test]
fn s3_signs_the_wire_path_as_is() {
    let mut req = request("GET", "/a%20b//../c", Some("x=a%2Fb&y"), &[], b"");
    req.service = "s3";
    let signed = sigv4::sign_parts(&req, &keys(None), true).unwrap();
    assert!(
        signed
            .canonical_request
            .starts_with("GET\n/a%20b//../c\nx=a%2Fb&y=\n")
    );
    req.service = "service";
    let signed = sigv4::sign_parts(&req, &keys(None), true).unwrap();
    assert!(
        signed
            .canonical_request
            .starts_with("GET\n/c\nx=a%2Fb&y=\n")
    );
    let req = request("GET", "/a%20b/", None, &[], b"");
    let signed = sigv4::sign_parts(&req, &keys(None), true).unwrap();
    assert!(signed.canonical_request.starts_with("GET\n/a%2520b/\n"));
}
