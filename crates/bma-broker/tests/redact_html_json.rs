//! The HTML-safe JSON spellings: Go's `encoding/json`, Gson and Rails write `<`, `>`, `&` (Gson
//! also `=` and `'`) and the two line separators as `\uXXXX` by default. A bound API that echoes
//! a token in a JSON error writes it that way, and a JSON parser turns it back into the token.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod spellings;

use bma_broker::{
    Credential, Injection, Needles, Redactor, SecretBytes, WEB_FORMS_MAX, Warning, needles_for,
};
use bma_types::BasicKey;
use spellings::{GO, GSON, LINE_SEPARATORS, all, escaped, html_safe, web};
use zeroize::Zeroizing;

const VALUES: &[&str] = &[
    // A base64 token: its padding is what Gson escapes.
    "AbCdEf123456==",
    "a<b>&c'd=e-token",
    "tag<script>&amp;'x'=1",
    "line\u{2028}sep\u{2029}x<y=é",
    "p\"ss\\w<rd/=\n",
];

fn needles(value: &str) -> Needles {
    let secret = SecretBytes::new(value.as_bytes().to_vec());
    Needles::build(&[&secret], &[]).unwrap().0
}

#[test]
fn a_secret_in_each_html_safe_json_spelling_is_scrubbed() {
    for value in VALUES {
        let needles = needles(value);
        for (name, set) in [("go", GO), ("gson", GSON), ("rails", LINE_SEPARATORS)] {
            for upper in [false, true] {
                let echoed = format!("{{\"echo\":\"{}\"}}", html_safe(value, set, upper));
                assert_eq!(
                    needles.scrub_str(&echoed).0,
                    "{\"echo\":\"[redacted]\"}",
                    "{name} upper={upper} {value:?}"
                );
            }
        }
    }
}

/// A page, a query string or a form field a framework wrote the value into.
#[test]
fn a_secret_in_a_page_or_a_url_is_scrubbed() {
    for value in [
        "blue & green horse!",
        "a'b\"c`d=e/f+g h~i*(j)",
        "é<x>&amp; y",
    ] {
        let needles = needles(value);
        for (name, echoed) in web(value) {
            let page = format!("<p title=\"x\">{echoed}</p>");
            assert_eq!(
                needles.scrub_str(&page).0,
                "<p title=\"x\">[redacted]</p>",
                "{name}: {echoed}"
            );
        }
    }
}

/// The reviewer's case: a Java API answers `invalid key AbCdEf123456\u003d\u003d`.
#[test]
fn a_token_ending_in_padding_does_not_come_back_through_gson() {
    let needles = needles("AbCdEf123456==");
    let echoed = r#"{"error":"invalid key AbCdEf123456\u003d\u003d"}"#;
    assert_eq!(echoed.len(), 48, "the escapes are in the test's text");
    assert_eq!(
        needles.scrub_str(echoed).0,
        r#"{"error":"invalid key [redacted]"}"#
    );
    let upper = r#"{"error":"invalid key AbCdEf123456\u003D\u003D"}"#;
    assert_eq!(
        needles.scrub_str(upper).0,
        r#"{"error":"invalid key [redacted]"}"#
    );
}

/// Every form, plain and escaped, split across two chunks at every offset. The escaped forms
/// are the longest needles, so they decide how much the stream holds back.
#[test]
fn every_form_split_at_every_offset_is_scrubbed() {
    for value in VALUES.iter().chain(&["canary-stream-secret/+?"]) {
        let needles = needles(value);
        let forms = all(value.as_bytes());
        assert!(forms.len() >= escaped(value.as_bytes()).len() + 5);
        for form in forms {
            let body = [b"<".as_slice(), &form, b">"].concat();
            for split in 0..=body.len() {
                let mut redactor = Redactor::new(needles.clone());
                let mut out = redactor.push(&body[..split]).to_vec();
                out.extend_from_slice(&redactor.push(&body[split..]));
                out.extend_from_slice(&redactor.finish());
                assert_eq!(
                    out,
                    b"<[redacted]>",
                    "{value:?} as {:?} split at {split}",
                    String::from_utf8_lossy(&form)
                );
            }
        }
    }
}

/// The page and URL forms double what the matcher holds, so they stop at 16 KiB of secrets in
/// one call. The other forms are looked for whatever the size.
#[test]
fn a_very_long_secret_is_looked_for_in_the_plain_forms_only() {
    for (length, as_page) in [(WEB_FORMS_MAX, true), (WEB_FORMS_MAX + 1, false)] {
        let numbered: String = (0..length).map(|n| format!("{n}&")).collect();
        let value = &numbered[..length];
        let needles = needles(value);
        let page = value.replace('&', "&amp;");
        assert_eq!(needles.scrub_str(&page).0 == "[redacted]", as_page);
        assert_eq!(needles.scrub_str(value).0, "[redacted]");
    }
}

/// The limit is of secret bytes: plain text a rule writes beside a secret does not count, and a
/// page that shows the whole of it shows no secret.
#[test]
fn plain_text_beside_a_secret_leaves_every_spelling_looked_for() {
    let secret = "made&up<words>0001";
    let rendered = format!("{}{secret}", "plain ".repeat(WEB_FORMS_MAX / 6));
    let value = SecretBytes::new(secret.as_bytes().to_vec());
    let (needles, _) = Needles::build(&[&value], &[rendered.as_bytes()]).unwrap();
    for echoed in ["made&amp;up&lt;words&gt;0001", "made%26up%3Cwords%3E0001"] {
        assert_eq!(needles.scrub_str(echoed).0, "[redacted]");
        let page = format!("{}{echoed}", "plain ".repeat(WEB_FORMS_MAX / 6));
        assert!(!needles.scrub_str(&page).0.contains(echoed));
    }
}

/// A user name that is the key of a Basic login is looked for in every spelling: also when another
/// secret of the call (a proxy's password) stands inside it, and however long the word beside it is.
#[test]
fn a_key_inside_a_pair_is_looked_for_as_any_other_secret() {
    let key = "ab<made>up&token/key+1";
    let injection = Injection::BasicPair {
        key: BasicKey::Username,
    };
    let proxy = SecretBytes::new(b"made".to_vec());
    for word in [String::new(), "x".repeat(WEB_FORMS_MAX + 1)] {
        let pair = SecretBytes::new(format!("{key}:{word}").into_bytes());
        let credential = Credential {
            injection: &injection,
            secret: &pair,
        };
        let login = (&proxy, Zeroizing::new(b"agent:made".to_vec()));
        let (needles, warnings) = needles_for(Some(credential), None, Some(login)).unwrap();
        assert_eq!(warnings, [Warning::ShortSecret], "the proxy's password");
        let whole = format!("{key}:{word}");
        for echoed in [
            "ab&lt;made&gt;up&amp;token/key+1",
            "ab%3Cmade%3Eup%26token%2Fkey%2B1",
            key,
            &whole,
        ] {
            assert_eq!(needles.scrub_str(echoed).0, "[redacted]", "{echoed:.40}");
        }
    }
}

/// The keys of an AWS value are written in its JSON with escapes, and are secrets as they are.
#[test]
fn a_short_aws_key_warns_also_when_the_value_escapes_it() {
    let injection = Injection::AwsSigv4 {
        region: "eu-west-1".into(),
        service: "s3".into(),
    };
    let value =
        br#"{"access_key_id":"AKIDEXAMPLE","secret_access_key":"a\"bc","session_token":""}"#;
    let secret = SecretBytes::new(value.to_vec());
    let credential = Credential {
        injection: &injection,
        secret: &secret,
    };
    let (needles, warnings) = needles_for(Some(credential), None, None).unwrap();
    assert_eq!(warnings, [Warning::ShortSecret]);
    assert_eq!(needles.scrub_str("key a\"bc!").0, "key [redacted]!");
}
