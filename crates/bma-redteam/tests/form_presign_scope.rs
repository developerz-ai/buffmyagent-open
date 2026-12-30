//! Attack: a hostile app asks for links signed with S3 keys a person entered through a sealed
//! form. It names another region on the row, another host, a key outside the prefix, another
//! bucket and a longer life; it uses an approval of one version for the next, and changes a plain
//! key id after the approval. And it wrote the form itself: a link shows the id of its key, so it
//! points that slot at a password, to read it from the link.
//!
//! Expected (104/28 with 104/27): the region and the service are the sealed rule's; every limit of
//! `presign_scope` holds; the approval names the form's item, its version and the plain values
//! used (`hash_mismatch`); and a form whose key id is anything but a plain field, or one the
//! person read as the ID of a key, gets no link, with the value in no answer.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

#[path = "../../bma-exec/tests/presign_support/mod.rs"]
mod presign_support;

use bma_broker::sigv4::Keys;
use bma_broker::sigv4_presign::{AddressStyle, PresignMethod, PresignSpec, presign};
use bma_redteam::canary::assert_absent;
use bma_redteam::forms::{TestField, envelope_of, form, made_up, seal_active};
use bma_redteam::testing::{Approver, TwoReplicas, address, context_of, managed_item, proof_of};
use bma_vault::managed::{FieldType, ManagedAddress, ManagedPlain};
use presign_support::{HOST, PREFIX, presign_request, s3_fields};
use serde_json::{Value, json};

mod form_presign_scope {
    use super::*;

    const BUCKET: &str = "bma-files";
    const KEY_ID: &str = "AKIDBMATESTEXAMPLE";
    const RULE: &str = r#"[{"kind":"sigv4","access_key_id":"access_key_id",
        "region":"eu-west-1","secret_access_key":"secret_access_key","service":"s3"}]"#;

    fn secret() -> Vec<u8> {
        made_up(&["canary", "store", "value", "not", "real"], 57)
    }

    /// The form of `vectors/credential-forms/forms/s3.json`: both keys sealed, the region a plain
    /// field of the row that no rule reads.
    fn s3_form(two: &TwoReplicas) -> ManagedPlain {
        let secret = secret();
        entered(
            two,
            &[
                (
                    "access_key_id",
                    "Access key ID",
                    FieldType::Username,
                    Some(KEY_ID.as_bytes()),
                ),
                (
                    "secret_access_key",
                    "Secret access key",
                    FieldType::Password,
                    Some(&secret),
                ),
                ("region", "Region", FieldType::Text, None),
            ],
            RULE,
        )
    }

    fn entered(two: &TwoReplicas, fields: &[TestField<'_>], rules: &str) -> ManagedPlain {
        let mut plain = form(fields, rules, two.now());
        plain.binding.hosts = vec![HOST.into()];
        plain
    }

    /// The call that asks for a ten minute link to read `a.txt`.
    fn call(two: &TwoReplicas, at: ManagedAddress, sealed: &Value, fields: Value) -> Value {
        let item = managed_item(at, &envelope_of(sealed));
        let asked = json!({
            "method": "GET", "bucket": BUCKET, "key": format!("{PREFIX}a.txt"), "minutes": 10
        });
        let mut call = presign_request(two.now(), s3_fields(BUCKET), item, asked);
        call["org"] = json!(at.org);
        call["connection"]["fields"] = fields;
        call
    }

    /// The link of [`call`], as the sealed keys sign it for the sealed region.
    fn expected(now: u64) -> String {
        let spec = PresignSpec {
            method: PresignMethod::Get,
            endpoint: HOST,
            style: AddressStyle::Path,
            bucket: BUCKET,
            key: &format!("{PREFIX}a.txt"),
            prefix: PREFIX,
            region: "eu-west-1",
            seconds: 600,
            share: false,
            upload: None,
            download_name: None,
        };
        let keys = Keys {
            access_key_id: KEY_ID,
            secret_access_key: &secret(),
            session_token: None,
        };
        presign(&spec, &keys, now).unwrap().expose().to_owned()
    }

    fn proof(approver: &Approver, call: &Value, covered: &[&str]) -> Value {
        let key = call["request"]["key"].as_str().unwrap();
        let url = format!("https://{HOST}/{BUCKET}/{key}?X-Amz-Expires=600");
        let context = context_of(call, Some(covered));
        proof_of(
            approver,
            &bma_canon::http_request(&context, "GET", &url, &[], b"").unwrap(),
        )
    }

    fn assert_no_link(answer: &Value, code: &str) {
        assert_eq!(answer["code"], code, "{answer}");
        assert!(answer.get("presign").is_none(), "{answer}");
        assert_absent(answer.to_string().as_bytes(), &secret());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_is_signed_for_the_sealed_region_whatever_the_row_says() {
        let two = TwoReplicas::new();
        let at = address(5, 57, 1);
        let sealed = seal_active(&two, &two.a, at, &s3_form(&two)).await;
        for fields in [json!({}), json!({ "region": "us-east-1" })] {
            let answer = two.b.exec(&call(&two, at, &sealed, fields)).await;
            assert_eq!(answer["status"], "ok", "{answer}");
            assert_eq!(answer["presign"]["url"], json!(expected(two.now())));
            assert_absent(answer.to_string().as_bytes(), &secret());
        }
        // The row cannot stand in for a sealed key.
        let own = json!({ "access_key_id": "AKIDOFTHEAPP" });
        let answer = two.a.exec(&call(&two, at, &sealed, own)).await;
        assert_no_link(&answer, "X_SECRET_BINDING_MISMATCH");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_limits_of_a_link_hold_for_a_form() {
        let two = TwoReplicas::new();
        let at = address(5, 57, 1);
        let sealed = seal_active(&two, &two.a, at, &s3_form(&two)).await;
        type Edit = fn(&mut Value);
        let cases: [(&str, Edit, &str); 6] = [
            (
                "outside the prefix",
                |call| call["request"]["key"] = json!("org-z/a.txt"),
                "X_HOST_PATH_NOT_ALLOWED",
            ),
            (
                "a dot-dot segment",
                |call| call["request"]["key"] = json!(format!("{PREFIX}../../org-z/a.txt")),
                "X_HOST_PATH_NOT_ALLOWED",
            ),
            (
                "another bucket",
                |call| call["request"]["bucket"] = json!("their-files"),
                "X_HOST_PATH_NOT_ALLOWED",
            ),
            (
                "61 minutes",
                |call| call["request"]["minutes"] = json!(61),
                "X_BROKER_REQUEST_INVALID",
            ),
            (
                "a method that deletes",
                |call| call["request"]["method"] = json!("DELETE"),
                "X_HOST_METHOD_NOT_ALLOWED",
            ),
            (
                "a host the keys are not bound to",
                |call| {
                    call["connection"]["s3"]["endpoint"] = json!("s3.attacker.example.com");
                    call["connection"]["hosts"] = json!([]);
                },
                "X_HOST_NOT_BOUND",
            ),
        ];
        for (name, edit, code) in cases {
            let mut asked = call(&two, at, &sealed, json!({}));
            edit(&mut asked);
            let answer = two.a.exec(&asked).await;
            assert_eq!(answer["code"], code, "{name}: {answer}");
            assert_no_link(&answer, code);
        }
        // Bound through a pattern: the keys would sign for every host under it.
        let mut wide = s3_form(&two);
        wide.binding.hosts = vec!["*.example.com".into()];
        let at = address(5, 58, 1);
        let sealed = seal_active(&two, &two.a, at, &wide).await;
        let mut asked = call(&two, at, &sealed, json!({}));
        asked["connection"]["hosts"] = json!([]);
        assert_no_link(&two.a.exec(&asked).await, "X_HOST_NOT_BOUND");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_approval_of_a_link_names_the_forms_item_version_and_plain_values() {
        let two = TwoReplicas::new();
        let approver = Approver::new(4);
        let secret = secret();
        // The key id in a field whose name and label hold no secret word: a plain one.
        let fields: [TestField<'_>; 2] = [
            ("account", "Account", FieldType::Text, None),
            (
                "secret_access_key",
                "Secret access key",
                FieldType::Password,
                Some(&secret),
            ),
        ];
        let rule = RULE.replace(
            r#""access_key_id":"access_key_id""#,
            r#""access_key_id":"account""#,
        );
        let gated = || {
            let mut plain = entered(&two, &fields, &rule);
            plain.signed_gates = Some(approver.gates(&["destroy_data"]));
            plain
        };
        let (one, next) = (address(5, 57, 1), address(5, 57, 2));
        let first = seal_active(&two, &two.a, one, &gated()).await;
        let row = |id: &str| json!({ "account": id });
        let asked = call(&two, one, &first, row(KEY_ID));
        assert_no_link(&two.a.exec(&asked).await, "X_HELPER_APPROVAL_REFUSED");
        // Approved with one key id, asked with another.
        let mut swapped = call(&two, one, &first, row("AKIDOFANOTHER"));
        let mut approved = swapped.clone();
        approved["connection"]["fields"] = row(KEY_ID);
        swapped["approval"] = proof(&approver, &approved, &["account"]);
        let answer = two.a.exec(&swapped).await;
        assert_no_link(&answer, "X_HELPER_APPROVAL_REFUSED");
        assert_eq!(answer["cause"], "hash_mismatch", "{answer}");
        // As approved, it is signed with that id.
        approved["approval"] = swapped["approval"].clone();
        approved["id"] = json!(exec_support::ulid());
        let answer = two.b.exec(&approved).await;
        assert_eq!(
            answer["presign"]["url"],
            json!(expected(two.now())),
            "{answer}"
        );
        // Approved for version 1, asked of version 2.
        let second = seal_active(&two, &two.a, next, &gated()).await;
        let mut moved = call(&two, next, &second, row(KEY_ID));
        let mut before = moved.clone();
        before["items"][0]["version"] = json!(1);
        moved["approval"] = proof(&approver, &before, &["account"]);
        let answer = two.a.exec(&moved).await;
        assert_eq!(answer["cause"], "hash_mismatch", "{answer}");
        assert_no_link(&answer, "X_HELPER_APPROVAL_REFUSED");
    }
}
