//! Attack: a service takes its token as the user name of a Basic login, and the bound host answers
//! with the login it was sent: the whole header, the pair, and the user name alone, plain, encoded and
//! as a web page writes it, with a status that is fine and with one that refuses.
//!
//! Expected: a secret sealed with the user name as its key (`basic_pair`) reaches the host as it was
//! typed, and no answer carries the user name in any of these. The fixed word beside it is no secret.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bma_redteam::answers::{inline_body, post_clean};
use bma_redteam::canary::{assert_absent, canary};
use bma_redteam::testing::*;
use bma_types::BasicKey;
use bma_vault::Injection;

fn login(request: &Recorded) -> (String, String) {
    let sent = request.header("authorization").unwrap();
    let sent = sent.strip_prefix("Basic ").unwrap().to_owned();
    let pair = String::from_utf8(STANDARD.decode(&sent).unwrap()).unwrap();
    (sent, pair)
}

fn echo(request: &Recorded) -> Vec<Vec<u8>> {
    let (sent, pair) = login(request);
    let (username, password) = pair.split_once(':').unwrap();
    let page = username.replace('&', "&amp;").replace('<', "&lt;");
    let status = if request.target == "/refused" {
        401
    } else {
        200
    };
    let body = [
        &sent,
        &pair,
        username,
        &STANDARD.encode(username),
        &URL_SAFE_NO_PAD.encode(username),
        &hex::encode(username),
        &page,
        password,
    ]
    .join("|");
    reply(status, &[("x-request-id", username)], body.as_bytes())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_in_the_user_name_never_comes_back() {
    let token = [&canary(1)[..], b"&<"].concat();
    for (n, word) in ["", "x-oauth-basic"].into_iter().enumerate() {
        let two = TwoReplicas::new();
        let host = two.upstream("api.example.com", BOUND_IP, echo).await;
        let pair = [&token[..], b":", word.as_bytes()].concat();
        let mut entered = plain(&pair, two.now());
        entered.inject = Injection::BasicPair {
            key: BasicKey::Username,
        };
        let item = address(1, 7, 1);
        let envelope = two.seal_active(&two.a, item, &entered).await.envelope;
        for (i, path) in ["seen", "refused"].into_iter().enumerate() {
            let url = format!("https://api.example.com/{path}");
            let id = (10 * n + i + 1) as u64;
            let call = managed_exec(id, two.now(), item, &envelope, "GET", &url);
            let answer = post_clean(&two.a, "/v1/exec", &call, &token).await;
            assert_eq!(answer["status"], "ok", "{answer}");
            assert_absent(answer.to_string().as_bytes(), &token);
            let text = String::from_utf8(inline_body(&answer)).unwrap();
            let hidden = ["[redacted]"; 7].join("|");
            assert_eq!(text, format!("{hidden}|{word}"), "{path}");
        }
        let sent = host.requests();
        assert_eq!(sent.len(), 2);
        for request in &sent {
            assert_eq!(login(request).1.as_bytes(), pair);
        }
    }
}
