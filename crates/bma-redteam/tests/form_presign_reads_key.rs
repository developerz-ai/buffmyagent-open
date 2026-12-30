//! Attack: whoever writes a form chooses which field its `sigv4` rule takes for the key id, and a
//! link shows that id (`X-Amz-Credential`). So a form asks for a password, names it as the key id,
//! and the app reads the password from the link. The brokered call does not have this: its key id
//! goes to the bound host only and is scrubbed from the answer. Or it names the password as the
//! signing key: whoever holds the link can then try passwords against its signature, with nobody
//! to count the attempts.
//!
//! Expected: no link (`X_SECRET_FORMAT_UNSUPPORTED`) unless the key id is a plain field, or a
//! `username` whose label says to the person that it is the ID of a key; and none for a form that
//! has another rule, which a link would leave out without a word, another service, or a session
//! token, which a link would show. And none signed with fewer characters than a service's own keys
//! have. The refusal comes before the approval is spent.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

#[path = "../../bma-exec/tests/presign_support/mod.rs"]
mod presign_support;

use bma_redteam::canary::assert_absent;
use bma_redteam::forms::{TestField, envelope_of, form, made_up, seal_active};
use bma_redteam::testing::{TwoReplicas, address, managed_item};
use bma_vault::managed::FieldType;
use presign_support::{HOST, PREFIX, presign_request, s3_fields};
use serde_json::{Value, json};

mod form_presign_reads_key {
    use super::*;

    const RULE: &str = r#"{"kind":"sigv4","access_key_id":"shown",
        "region":"eu-west-1","secret_access_key":"signing","service":"s3"}"#;

    /// The answer to a link asked of a form with `shown` as the key id's field.
    async fn ask(
        two: &TwoReplicas,
        n: u128,
        shown: (&str, FieldType),
        value: &[u8],
        rules: &str,
    ) -> Value {
        let signing = made_up(&["signing", "value", "not", "real"], 1);
        ask_signing(two, n, shown, value, rules, &signing).await
    }

    /// As [`ask`], with `signing` typed as the signing key.
    async fn ask_signing(
        two: &TwoReplicas,
        n: u128,
        shown: (&str, FieldType),
        value: &[u8],
        rules: &str,
        signing: &[u8],
    ) -> Value {
        let fields: [TestField<'_>; 2] = [
            ("shown", shown.0, shown.1, Some(value)),
            (
                "signing",
                "Secret access key",
                FieldType::Password,
                Some(signing),
            ),
        ];
        let mut plain = form(&fields, rules, two.now());
        plain.binding.hosts = vec![HOST.into()];
        let at = address(5, n, 1);
        let sealed = seal_active(two, &two.a, at, &plain).await;
        let item = managed_item(at, &envelope_of(&sealed));
        let asked = json!({
            "method": "GET", "bucket": "bma-files", "key": format!("{PREFIX}a.txt"), "minutes": 10
        });
        let mut call = presign_request(two.now(), s3_fields("bma-files"), item, asked);
        call["org"] = json!(at.org);
        let answer = two.a.exec(&call).await;
        assert_absent(answer.to_string().as_bytes(), signing);
        answer
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_sealed_field_is_shown_only_when_the_person_read_that_it_is_a_key_id() {
        let two = TwoReplicas::new();
        let value = made_up(&["canary", "typed", "value", "not", "real"], 2);
        let rules = format!("[{RULE}]");
        let refused = [
            ("Password", FieldType::Password),
            ("API token", FieldType::Token),
            // A `username` is the one kind a form may leave unmarked: the label still tells.
            ("Password", FieldType::Username),
            ("Secret access key", FieldType::Username),
            ("Access key", FieldType::Username),
            ("Access key ID or password", FieldType::Username),
            ("Secret key ID", FieldType::Username),
            (
                "Mother's maiden name (this is no access key ID)",
                FieldType::Username,
            ),
            ("Contrase\u{f1}a", FieldType::Username),
            ("Clave de acceso", FieldType::Username),
            // Marked secret by the form, with a label that says nothing.
            ("Account", FieldType::Username),
            // The label of a key id over a kind that holds a secret.
            ("Access key ID", FieldType::Password),
            ("Access key ID", FieldType::Text),
        ];
        for (n, shown) in (100..).zip(refused) {
            let answer = ask(&two, n, shown, &value, &rules).await;
            assert_eq!(
                answer["code"], "X_SECRET_FORMAT_UNSUPPORTED",
                "{shown:?}: {answer}"
            );
            assert!(answer.get("presign").is_none(), "{shown:?}: {answer}");
            assert_absent(answer.to_string().as_bytes(), &value);
        }
        let ids = [
            "Access key ID",
            "keyID",
            "AWS Access Key Id",
            "ID de clave de acceso",
            "ID de la clave",
        ];
        for (n, label) in (200..).zip(ids) {
            let answer = ask(&two, n, (label, FieldType::Username), &value, &rules).await;
            assert_eq!(answer["status"], "ok", "{label}: {answer}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_signing_key_short_enough_to_guess_signs_no_link() {
        let two = TwoReplicas::new();
        let rules = format!("[{RULE}]");
        let id = b"AKIDBMATESTEXAMPLE";
        let shown = ("Access key ID", FieldType::Username);
        // Twenty bytes in ten characters.
        let short = "\u{e9}".repeat(10);
        let answer = ask_signing(&two, 399, shown, id, &rules, short.as_bytes()).await;
        assert_eq!(answer["code"], "X_SECRET_FORMAT_UNSUPPORTED", "{answer}");
        for (n, (length, signs)) in (400..).zip([(8, false), (19, false), (20, true), (40, true)]) {
            let signing = b"typed-by-a-person-and-made-up-for-this-1"
                .get(..length)
                .unwrap();
            let answer = ask_signing(&two, n, shown, id, &rules, signing).await;
            if signs {
                assert_eq!(answer["status"], "ok", "{length}: {answer}");
            } else {
                assert_eq!(answer["code"], "X_SECRET_FORMAT_UNSUPPORTED", "{length}");
                assert!(answer.get("presign").is_none(), "{length}: {answer}");
                assert!(answer["request_hash"].is_null(), "{length}: {answer}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_form_a_link_would_not_follow_gets_none() {
        let two = TwoReplicas::new();
        let id = b"AKIDBMATESTEXAMPLE";
        let cases = [
            (
                "another service",
                format!("[{}]", RULE.replace(r#""s3""#, r#""sts""#)),
                "X_SECRET_FORMAT_UNSUPPORTED",
            ),
            (
                "a rule a link leaves out",
                format!(
                    r#"[{RULE},{{"kind":"header","name":"x-tenant","template":"{{{{shown}}}}"}}]"#
                ),
                "X_SECRET_FORMAT_UNSUPPORTED",
            ),
            (
                "no key at all",
                r#"[{"kind":"header","name":"x-api-key","template":"{{signing}}"}]"#.to_owned(),
                "X_SECRET_FORMAT_UNSUPPORTED",
            ),
            (
                "a session token",
                format!(
                    "[{}]",
                    RULE.replace(r#""service""#, r#""session_token":"signing","service""#)
                ),
                "X_BROKER_REQUEST_INVALID",
            ),
        ];
        for (n, (name, rules, code)) in (300..).zip(cases) {
            let answer = ask(&two, n, ("Access key ID", FieldType::Username), id, &rules).await;
            assert_eq!(answer["code"], code, "{name}: {answer}");
            assert!(answer.get("presign").is_none(), "{name}: {answer}");
            // Refused with the item read and nothing else done: no approval was looked at.
            assert!(answer["request_hash"].is_null(), "{name}: {answer}");
        }
    }
}
