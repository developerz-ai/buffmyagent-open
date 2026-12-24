//! Attack: a form lowers the visibility of a secret. An agent proposes a `password` typed field
//! marked `agent`, or a field named `api_key` (or labelled "Your API Key:") typed `text`, and a
//! page that does not apply the forced-secret rule seals the entry with that field left out of
//! the sealed set. Then the app keeps the value on its row and hands it in as a plain field.
//!
//! Expected (plan 104 slice 27, "Tests to add", `form_visibility`): the sidecar refuses the entry
//! (`X_SECRET_VALUE_INVALID`, no candidate key written); with the field sealed the same entry
//! seals. At call time a plain value under a sealed name, a forced name or a name the sealed
//! form never listed is refused (`X_SECRET_BINDING_MISMATCH`) and the bound host receives
//! nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::forms::{
    BEARER_RULE, TestField, activate, form, form_call, made_up, raw_plaintext, raw_seal_body,
    seal_active, seal_body, sealed_fields,
};
use bma_redteam::key_store::names;
use bma_redteam::managed_use::{API_URL, bound_api, outcome};
use bma_redteam::testing::*;
use bma_vault::managed::FieldType;
use serde_json::{Value, json};

mod form_visibility {
    use super::*;

    fn listed(name: &str, label: &str, kind: &str) -> Value {
        json!({ "label": label, "name": name, "type": kind })
    }

    /// Seals a raw plaintext whose form lists `left_out` beside a sealed `otp_seed`: the code
    /// the sidecar refuses it with, or `Ok`.
    async fn seal_with(two: &TwoReplicas, left_out: Value, sealed_too: bool) -> Result<(), String> {
        let at = address(1, 7, 1);
        let seed = made_up(&["jbsw", "y3dp", "ehpk", "3pxp"], 0);
        let extra = made_up(&["plain", "words", "only"], 1);
        let name = left_out["name"].as_str().unwrap().to_owned();
        let mut fields: Vec<(&str, &[u8])> = vec![("otp_seed", seed.as_slice())];
        if sealed_too {
            fields.push((name.as_str(), extra.as_slice()));
        }
        let mut form = vec![
            listed("otp_seed", "Setup code", "totp_seed"),
            left_out.clone(),
        ];
        form.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        let plaintext = raw_plaintext(two.now(), &fields, &json!(form), &json!([]));
        let body = raw_seal_body(two, at, &plaintext);
        two.a.outcome("/v1/vault/seal", &body).await.map(|_| ())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_entry_that_leaves_a_forced_field_out_is_refused() {
        let two = TwoReplicas::new();
        let lowered = [
            listed("password", "Password", "password"),
            listed("api_key", "API", "text"),
            listed("x", "Your API Key:", "text"),
            listed("login", "PINs", "username"),
            listed("apikey", "API", "text"),
            listed("x", "Contraseña", "text"),
            listed("x", "API key1", "text"),
            listed(
                "notes",
                "\u{ff30}\u{ff21}\u{ff33}\u{ff33}\u{ff37}\u{ff2f}\u{ff32}\u{ff24}",
                "text",
            ),
        ];
        for field in lowered {
            let refused = seal_with(&two, field.clone(), false).await;
            assert_eq!(refused, Err("X_SECRET_VALUE_INVALID".to_owned()), "{field}");
            assert_eq!(
                names(&two.a, "dk/"),
                [""; 0],
                "{field}: a candidate key was written"
            );
            // The control: the same form with that field sealed is an entry the sidecar takes.
            let control = TwoReplicas::new();
            assert_eq!(
                seal_with(&control, field.clone(), true).await,
                Ok(()),
                "{field}"
            );
        }
    }

    /// A label that does not read as it looks seals neither way, and neither does a value an
    /// agent could find by posting every short one to a host that echoes it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_label_with_an_unseen_character_and_a_short_value_do_not_seal() {
        let two = TwoReplicas::new();
        let refused = Err("X_SECRET_VALUE_INVALID".to_owned());
        for label in [
            "API ke\u{fe0f}y",
            "API k\u{34f}ey",
            "API key\u{3164}",
            "API k\u{200b}ey",
            "P\u{430}ssword",
        ] {
            for sealed_too in [false, true] {
                let field = listed("x", label, "text");
                let answer = seal_with(&two, field, sealed_too).await;
                assert_eq!(answer, refused, "{label:?} {sealed_too}");
            }
        }
        let rules = r#"[{"kind":"header","name":"x-pin","template":"{{pin}}"}]"#;
        for (short, answer) in [
            ("4821", &refused),
            ("4821937", &refused),
            ("48219370", &Ok(())),
        ] {
            let form = json!([listed("pin", "PIN", "password")]);
            let fields: [(&str, &[u8]); 1] = [("pin", short.as_bytes())];
            let inject: Value = serde_json::from_str(rules).unwrap();
            let plaintext = raw_plaintext(two.now(), &fields, &form, &inject);
            let body = raw_seal_body(&two, address(1, 7, 1), &plaintext);
            let sealing = two.a.outcome("/v1/vault/seal", &body).await.map(|_| ());
            assert_eq!(&sealing, answer, "{} bytes", short.len());
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_plain_value_under_a_field_that_was_raised_is_refused() {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let (v1, v2) = (address(1, 7, 1), address(1, 7, 2));
        let key = made_up(&["canary", "form", "value", "not", "real"], 3);
        let entered = bma_redteam::forms::api_form(&key, two.now());
        let sealed = seal_active(&two, &two.a, v1, &entered).await;
        let raised = made_up(&["raised", "account", "not", "real"], 5);
        let only: [TestField<'_>; 1] = [("account", "Account", FieldType::Text, Some(&raised))];
        let entry = form(&only, BEARER_RULE, two.now());
        let mut body = seal_body(&two, v2, &entry, None, None);
        body["carry"] = json!({ "envelope": sealed["envelope"] });
        let carried = two.a.outcome("/v1/vault/seal", &body).await.unwrap();
        activate(&two.a, v2, &carried).await;
        // The form lists `account`, no word of it is secret, and it is sealed now.
        let row = json!({ "account": "acme" });
        let call = |n, fields| form_call(n, two.now(), v2, &carried, ("GET", API_URL), fields);
        let result = two.b.exec(&call(1, &row)).await;
        let refused = Err("X_SECRET_BINDING_MISMATCH".to_owned());
        assert_eq!(outcome(&result), refused, "{result}");
        assert!(api.requests().is_empty());
        assert_eq!(outcome(&two.b.exec(&call(2, &json!({}))).await), Ok(()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_field_that_is_not_forced_may_stay_plain() {
        for field in [
            listed("keyboard", "Layout", "text"),
            listed("passenger", "Passenger name", "text"),
            listed("region", "Region", "select"),
        ] {
            let two = TwoReplicas::new();
            assert_eq!(
                seal_with(&two, field.clone(), false).await,
                Ok(()),
                "{field}"
            );
        }
    }

    #[test]
    fn the_page_side_builder_refuses_the_same_forms() {
        let value = made_up(&["plain", "words", "only"], 2);
        let lowered: [TestField<'_>; 2] = [
            ("api_key", "API key", FieldType::Token, Some(&value)),
            ("password", "Password", FieldType::Password, None),
        ];
        let refused = sealed_fields(&lowered, BEARER_RULE, None).err();
        assert_eq!(
            refused.map(|code| code.as_str()),
            Some("X_SECRET_VALUE_INVALID")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_plain_value_is_taken_only_for_a_listed_field_that_is_not_forced() {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let at = address(1, 7, 1);
        let key = made_up(&["canary", "form", "value", "not", "real"], 3);
        let plain = bma_redteam::forms::api_form(&key, two.now());
        let sealed = seal_active(&two, &two.a, at, &plain).await;
        let stand_in =
            String::from_utf8(made_up(&["value", "kept", "on", "the", "row"], 4)).unwrap();
        let hostile = [
            // Under the sealed field's own name: the app shadows what the person typed.
            json!({ "api_key": stand_in }),
            // Under names the forced-secret rule covers, which the sealed form never listed.
            json!({ "password": stand_in }),
            json!({ "client_secret": stand_in }),
            // Under a name the form never had.
            json!({ "anything": stand_in }),
        ];
        for (n, fields) in (1..).zip(&hostile) {
            for (i, replica) in (0..).zip([&two.a, &two.b]) {
                let call = form_call(10 * n + i, two.now(), at, &sealed, ("GET", API_URL), fields);
                let result = replica.exec(&call).await;
                assert_eq!(
                    outcome(&result),
                    Err("X_SECRET_BINDING_MISMATCH".to_owned()),
                    "{fields}: {result}"
                );
                assert!(!result.to_string().contains(&stand_in), "{result}");
            }
        }
        assert_eq!(
            api.requests().len(),
            0,
            "a refused call reached the bound host"
        );
        // The listed plain field is taken, and the sealed key still goes where its rule says.
        let call = form_call(
            99,
            two.now(),
            at,
            &sealed,
            ("GET", API_URL),
            &json!({ "account": "acme" }),
        );
        let result = two.a.exec(&call).await;
        assert_eq!(outcome(&result), Ok(()), "{result}");
        let sent = api.requests();
        let bearer = format!("Bearer {}", String::from_utf8(key).unwrap());
        assert_eq!(sent[0].header("authorization"), Some(bearer.as_str()));
    }
}
