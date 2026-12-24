//! Attack: the app, alone, raises a plain field of a gated secret to a sealed one with a value of
//! its own, through `carry`: it restates the public gates, activates the version, and sends the
//! request a person approved while the old version was active.
//!
//! Expected (plan 104 slices 25, step 18, and 27): a carry onto a version with signed gates needs
//! an approver's statement that names this entry (`X_HELPER_GATE_SIGNATURE` otherwise, and the
//! old version stays active), and an approval names the version it was given for, so one of
//! version 1 runs nothing of version 2 (`X_HELPER_APPROVAL_REFUSED`, `hash_mismatch`). The
//! upstream sees only what a person approved.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::forms::{TestField, activate, form, form_call, made_up, seal_active, seal_body};
use bma_redteam::testing::*;
use bma_vault::managed::{FieldType, ManagedPlain};
use serde_json::{Value, json};

mod form_carry_gated {
    use super::*;

    const RULES: &str = r#"[
        {"kind":"header","name":"authorization","template":"Bearer {{api_key}}"},
        {"kind":"path","segment":1,"template":"{{account}}"}]"#;
    const URL: &str = "https://api.example.com/accounts/me/pay";
    const FORGED: &[u8] = b"another-account";

    /// The secret, or with `account` the entry that raises it, under the gates of `approver`.
    fn secret(two: &TwoReplicas, approver: &Approver, account: Option<&[u8]>) -> ManagedPlain {
        let key = made_up(&["canary", "form", "value", "not", "real"], 1);
        let all: [TestField<'_>; 2] = [
            ("account", "Account", FieldType::Text, account),
            ("api_key", "API key", FieldType::Token, Some(&key)),
        ];
        let listed = if account.is_some() { &all[..1] } else { &all };
        let mut plain = form(listed, RULES, two.now());
        plain.signed_gates = Some(approver.gates(&["destroy_data"]));
        plain
    }

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_field_raised_by_the_app_alone_moves_no_approved_call() {
        let two = TwoReplicas::new();
        let api = two
            .upstream("api.example.com", BOUND_IP, |_| reply(200, &[], b"ok"))
            .await;
        let approver = Approver::new(3);
        let (v1, v2) = (address(1, 7, 1), address(1, 7, 2));
        let sealed = seal_active(&two, &two.a, v1, &secret(&two, &approver, None)).await;
        let call = |n: u64, at, sealed: &Value, fields: &Value| {
            form_call(n, two.now(), at, sealed, ("POST", URL), fields)
        };
        // What the person approved, for version 1.
        let row = json!({ "account": "acme" });
        let approved = form_proof(&approver, &call(1, v1, &sealed, &row), &["account"]);

        // The app's entry, with nobody's agreement, on either replica.
        let entry = secret(&two, &approver, Some(FORGED));
        let mut body = seal_body(&two, v2, &entry, None, None);
        body["carry"] = json!({ "envelope": sealed["envelope"] });
        let ciphertext = body["entry"].as_str().unwrap().to_owned();
        let refused = Err("X_HELPER_GATE_SIGNATURE".to_owned());
        assert_eq!(two.a.outcome("/v1/vault/seal", &body).await, refused);
        // With a statement it signed itself.
        let raw = {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(ciphertext)
                .unwrap()
        };
        let statement = carry_statement(v2, &["account"], &raw, two.now() + 300);
        let signed = |by: &Approver| {
            let mut body = body.clone();
            body["carry"]["statement"] = json!(b64(&statement));
            body["carry"]["signature"] =
                json!({ "signer_spki": b64(&by.spki), "signature": b64(&by.sign(&statement)) });
            body
        };
        let own = signed(&Approver::new(9));
        assert_eq!(two.b.outcome("/v1/vault/seal", &own).await, refused);
        // Version 1 is still the active one, and the approved call runs as approved.
        let mut first = call(1, v1, &sealed, &row);
        first["approval"] = approved;
        let answer = two.b.exec(&first).await;
        assert_eq!(answer["status"], "ok", "{answer}");
        assert_eq!(api.requests().last().unwrap().target, "/accounts/acme/pay");

        // A person does raise the field: their next approval names the new version, and one they
        // gave for the old version runs nothing of the new.
        let waiting = form_proof(&approver, &call(2, v1, &sealed, &row), &["account"]);
        let carried = two.a.outcome("/v1/vault/seal", &signed(&approver)).await;
        let carried = carried.unwrap();
        activate(&two.b, v2, &carried).await;
        let mut moved = call(2, v2, &carried, &json!({}));
        moved["approval"] = waiting;
        let answer = two.a.exec(&moved).await;
        assert_eq!(answer["code"], "X_HELPER_APPROVAL_REFUSED", "{answer}");
        assert_eq!(answer["cause"], "hash_mismatch", "{answer}");
        assert_eq!(api.requests().len(), 1, "a refused call reached the API");
        let mut agreed = call(3, v2, &carried, &json!({}));
        agreed["approval"] = form_proof(&approver, &agreed, &[]);
        let answer = two.a.exec(&agreed).await;
        assert_eq!(answer["status"], "ok", "{answer}");
        let target = api.requests().last().unwrap().target.clone();
        assert_eq!(target, "/accounts/another-account/pay");
    }
}
