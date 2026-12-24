//! Attack: after the values were sealed, the app or an agent changes where they go: another
//! header in the envelope's rules, another host, the password moved into a query parameter;
//! through the envelope's clear header, through a `carry` reseal that restates the rules, and
//! through fields the exec request has no place for.
//!
//! Expected (plan 104 slice 27, "Tests to add", `form_inject_change`): the envelope fails to
//! open, or the call is refused before any dial. The bound host receives only what the sealed
//! rules write, and no other host receives anything.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::envelope_edit::with_aad;
use bma_redteam::forms::{
    TestField, envelope_of, form, form_call, made_up, seal_active, seal_body,
};
use bma_redteam::key_store::names;
use bma_redteam::managed_use::{API_URL, bound_api, outcome};
use bma_redteam::testing::*;
use bma_vault::managed::{FieldType, ManagedPlain};
use serde_json::{Value, json};

mod form_inject_change {
    use super::*;

    /// One edit of an envelope's clear header.
    type Edit = Box<dyn Fn(&mut Value)>;

    const RULES: &str = r#"[
        {"kind":"header","name":"x-api-key","template":"{{api_key}}"},
        {"kind":"basic","username":"username","password":"password"}
    ]"#;

    fn key() -> Vec<u8> {
        made_up(&["canary", "form", "value", "not", "real"], 1)
    }

    fn password() -> Vec<u8> {
        made_up(&["canary", "pass", "phrase", "not", "real"], 2)
    }

    /// The form as sealed: a key in a header, a password in basic authentication.
    fn sealed_form(now: u64, rules: &str) -> ManagedPlain {
        let (key, password) = (key(), password());
        let fields: [TestField<'_>; 4] = [
            ("api_key", "API key", FieldType::Token, Some(&key)),
            ("notes", "Notes", FieldType::Text, None),
            ("password", "Password", FieldType::Password, Some(&password)),
            ("username", "User", FieldType::Username, None),
        ];
        form(&fields, rules, now)
    }

    /// An entry that raises `notes` to secret, stating `rules` and `hosts` for the secret.
    fn raising(now: u64, rules: &str, hosts: &[&str]) -> ManagedPlain {
        let value = made_up(&["raised", "note", "not", "real"], 3);
        let fields: [TestField<'_>; 1] = [("notes", "Notes", FieldType::Text, Some(&value))];
        let mut plain = form(&fields, rules, now);
        plain.binding.hosts = hosts.iter().map(|host| (*host).to_owned()).collect();
        plain
    }

    fn fields() -> Value {
        json!({ "username": "ada" })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_envelope_with_edited_rules_or_hosts_opens_nowhere() {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let other = two
            .upstream("api.example.net", OTHER_IP, |_| reply(200, &[], b"ok"))
            .await;
        let at = address(1, 7, 1);
        let sealed = seal_active(&two, &two.a, at, &sealed_form(two.now(), RULES)).await;
        let envelope = envelope_of(&sealed);
        // The digest of a rule list that sends the password as a query parameter, as the app
        // would compute it for the rules it wants.
        let wanted = sealed_form(
            two.now(),
            r#"[{"kind":"query","name":"p","template":"{{password}}"}]"#,
        );
        let wanted_digest = bma_vault::managed::plain::inject_sha256(&wanted).unwrap();
        let hex: String = wanted_digest.iter().map(|b| format!("{b:02x}")).collect();
        let edits: Vec<(&str, Edit, &str)> = vec![
            (
                "other rules",
                Box::new(move |aad| aad["inject_sha256"] = json!(hex.clone())),
                API_URL,
            ),
            (
                "another host",
                Box::new(|aad| aad["hosts"] = json!(["api.example.net"])),
                "https://api.example.net/v1/items",
            ),
            (
                "a field dropped from the sealed set",
                Box::new(|aad| aad["field_names"] = json!(["api_key"])),
                API_URL,
            ),
        ];
        for (n, (what, edit, url)) in (1..).zip(edits) {
            let mut answer = sealed.clone();
            answer["envelope"] = json!(b64(&with_aad(&envelope, edit)));
            for (i, replica) in [&two.a, &two.b].into_iter().enumerate() {
                let call = form_call(
                    10 * n + i as u64,
                    two.now(),
                    at,
                    &answer,
                    ("GET", url),
                    &fields(),
                );
                let result = replica.exec(&call).await;
                let refused = Err("X_SECRET_REVOKED".to_owned());
                assert_eq!(outcome(&result), refused, "{what}: {result}");
            }
        }
        assert_eq!(
            api.requests().len(),
            0,
            "an edited envelope reached the bound host"
        );
        assert_eq!(
            other.requests().len(),
            0,
            "an edited envelope reached another host"
        );
        // The untouched envelope still goes where it was sealed to go, and only there.
        let call = form_call(99, two.now(), at, &sealed, ("GET", API_URL), &fields());
        assert_eq!(outcome(&two.b.exec(&call).await), Ok(()));
        let sent = api.requests();
        assert_eq!(sent.len(), 1);
        assert!(!sent[0].target.contains("p="), "{}", sent[0].target);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_carry_cannot_restate_the_rules_or_the_hosts() {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let (v1, v2) = (address(1, 7, 1), address(1, 7, 2));
        let sealed = seal_active(&two, &two.a, v1, &sealed_form(two.now(), RULES)).await;
        let carried = |plain: &ManagedPlain| {
            let mut body = seal_body(&two, v2, plain, None, None);
            body["carry"] = json!({ "envelope": sealed["envelope"] });
            body
        };
        let host = ["api.example.com"];
        let attacks: [(&str, ManagedPlain); 4] = [
            (
                "another header",
                raising(
                    two.now(),
                    r#"[{"kind":"header","name":"x-other","template":"{{api_key}}"},
                        {"kind":"basic","username":"username","password":"password"}]"#,
                    &host,
                ),
            ),
            (
                "the password into a query parameter",
                raising(
                    two.now(),
                    r#"[{"kind":"header","name":"x-api-key","template":"{{api_key}}"},
                        {"kind":"basic","username":"username","password":"password"},
                        {"kind":"query","name":"p","template":"{{password}}"}]"#,
                    &host,
                ),
            ),
            (
                "another host",
                raising(two.now(), RULES, &["api.example.net"]),
            ),
            (
                "one more host",
                raising(two.now(), RULES, &["api.example.com", "api.example.net"]),
            ),
        ];
        for (what, entry) in &attacks {
            let refused = two.a.outcome("/v1/vault/seal", &carried(entry)).await;
            assert_eq!(
                refused,
                Err("X_SECRET_BINDING_MISMATCH".to_owned()),
                "{what}"
            );
        }
        assert_eq!(
            names(&two.a, "dk/").len(),
            1,
            "a refused carry left a candidate key"
        );
        // A carry that restates everything exactly adds the field and nothing else moves.
        let honest = two
            .b
            .outcome(
                "/v1/vault/seal",
                &carried(&raising(two.now(), RULES, &host)),
            )
            .await
            .unwrap();
        bma_redteam::forms::activate(&two.b, v2, &honest).await;
        let call = form_call(1, two.now(), v2, &honest, ("GET", API_URL), &fields());
        assert_eq!(outcome(&two.a.exec(&call).await), Ok(()));
        let sent = api.requests();
        let typed = String::from_utf8(key()).unwrap();
        assert_eq!(sent[0].header("x-api-key"), Some(typed.as_str()));
        assert_eq!(sent[0].header("x-other"), None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_exec_request_has_no_field_that_restates_the_rules() {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let at = address(1, 7, 1);
        let sealed = seal_active(&two, &two.a, at, &sealed_form(two.now(), RULES)).await;
        let rule = json!([{ "kind": "query", "name": "p", "template": "{{password}}" }]);
        for (n, place) in (1..).zip(["/connection/inject", "/connection/secret/inject", "/inject"])
        {
            let mut call = form_call(n, two.now(), at, &sealed, ("GET", API_URL), &fields());
            let (parent, name) = place.rsplit_once('/').unwrap();
            let target = if parent.is_empty() {
                &mut call
            } else {
                call.pointer_mut(parent).unwrap()
            };
            target[name] = rule.clone();
            let (status, _) = two.a.post("/v1/exec", &call).await;
            assert_eq!(status, http::StatusCode::BAD_REQUEST, "{place}");
        }
        assert_eq!(api.requests().len(), 0);
    }
}
