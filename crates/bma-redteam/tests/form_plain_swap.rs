//! Attack: a person approves a call through a sealed form whose rules read a plain field: a
//! tenant header, a database user. Plain values are on the app's connection row, so the app
//! changes one after the approval and sends the call with the approval it has. It also drops the
//! value, and it moves one into a header the canonical request does not digest.
//!
//! Expected (plan 104 slice 27): the canonical request names the item version the rules are read
//! from and every plain field the call uses with its value, so another value is another request. `X_HELPER_APPROVAL_REFUSED`,
//! `hash_mismatch`, before anything is sent: the upstream saw no request, the database's address
//! was never looked up. A value a rule needs and the row lacks is refused before the approval is
//! read. The same call with the approved value goes. No sealed value, nor its
//! length, changes the hash.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::canary::assert_absent;
use bma_redteam::forms::{TestField, form, form_call, made_up, seal_active};
use bma_redteam::testing::*;
use bma_vault::managed::{FieldType, ManagedPlain};
use serde_json::{Value, json};

mod form_plain_swap {
    use super::*;

    const URL: &str = "https://api.example.com/v1/invoices";
    const DB_HOST: &str = "db.example.com";
    const TENANT_RULES: &str = r#"[
        {"kind":"header","name":"authorization","template":"Bearer {{api_key}}"},
        {"kind":"header","name":"x-tenant","template":"{{tenant}}"}
    ]"#;
    const KEY_RULES: &str =
        r#"[{"kind":"header","name":"authorization","template":"Bearer {{api_key}}"}]"#;
    const LOGIN_RULES: &str = r#"[{"kind":"sql_login","username":"username",
        "password":"password","database":"database"}]"#;

    fn key() -> Vec<u8> {
        made_up(&["canary", "form", "value", "not", "real"], 7)
    }

    fn mismatch() -> (String, String) {
        ("X_HELPER_APPROVAL_REFUSED".into(), "hash_mismatch".into())
    }

    /// A form with a sealed key and the plain field `tenant`, gated by `approver`.
    fn tenant_form(two: &TwoReplicas, rules: &str, approver: &Approver) -> ManagedPlain {
        let key = key();
        let fields: [TestField<'_>; 2] = [
            ("api_key", "API key", FieldType::Token, Some(&key)),
            ("tenant", "Tenant", FieldType::Text, None),
        ];
        let mut plain = form(&fields, rules, two.now());
        plain.signed_gates = Some(approver.gates(&["destroy_data"]));
        plain
    }

    async fn refused(on: &Sidecar, call: &Value) -> (String, String) {
        let (_, answer) = on.post("/v1/exec", call).await;
        assert_absent(answer.to_string().as_bytes(), &key());
        assert_ne!(answer["status"], "ok", "ran: {answer}");
        let text = |name: &str| answer[name].as_str().unwrap_or_default().to_owned();
        (text("code"), text("cause"))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_tenant_changed_after_the_approval_is_never_sent() {
        let two = TwoReplicas::new();
        let approver = Approver::new(3);
        let api = two
            .upstream("api.example.com", BOUND_IP, |_| reply(200, &[], b"ok"))
            .await;
        let at = address(1, 7, 1);
        let plain = tenant_form(&two, TENANT_RULES, &approver);
        let sealed = seal_active(&two, &two.a, at, &plain).await;
        let call = |n: u64, tenant: &str| {
            let fields = json!({ "tenant": tenant });
            with_body(
                form_call(n, two.now(), at, &sealed, ("POST", URL), &fields),
                b"{\"amount\":5000}",
            )
        };
        let approval = |call: &Value| form_proof(&approver, call, &["tenant"]);

        // Approved for tenant A, sent for tenant B.
        let mut swapped = call(1, "tenant-b");
        swapped["approval"] = approval(&call(1, "tenant-a"));
        assert_eq!(refused(&two.a, &swapped).await, mismatch());
        // Approved for tenant A, sent without one.
        let mut dropped = call(2, "tenant-a");
        dropped["approval"] = approval(&dropped);
        dropped["connection"]["fields"] = json!({});
        let unknown = ("X_SECRET_FORMAT_UNSUPPORTED".to_owned(), String::new());
        assert_eq!(refused(&two.b, &dropped).await, unknown);
        assert!(api.requests().is_empty(), "a refused call reached the API");

        // As approved, it goes.
        let mut approved = call(3, "tenant-a");
        approved["approval"] = approval(&approved);
        let result = two.b.exec(&approved).await;
        assert_eq!(result["status"], "ok", "{result}");
        let sent = api.requests();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].header("x-tenant"), Some("tenant-a"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_approval_of_one_version_does_not_run_the_next() {
        let two = TwoReplicas::new();
        let approver = Approver::new(3);
        let api = two
            .upstream("api.example.com", BOUND_IP, |_| reply(200, &[], b"ok"))
            .await;
        // The same form, the same values and the same gates, entered twice.
        let (one, next) = (address(1, 7, 1), address(1, 7, 2));
        let entered = || tenant_form(&two, TENANT_RULES, &approver);
        let first = seal_active(&two, &two.a, one, &entered()).await;
        let second = seal_active(&two, &two.a, next, &entered()).await;
        let fields = json!({ "tenant": "tenant-a" });
        let call = |at, sealed| form_call(1, two.now(), at, sealed, ("POST", URL), &fields);
        let mut moved = call(next, &second);
        moved["approval"] = form_proof(&approver, &call(one, &first), &["tenant"]);
        assert_eq!(refused(&two.a, &moved).await, mismatch());
        assert!(api.requests().is_empty(), "a refused call reached the API");
        moved["approval"] = form_proof(&approver, &moved, &["tenant"]);
        let result = two.b.exec(&moved).await;
        assert_eq!(result["status"], "ok", "{result}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_database_user_changed_after_the_approval_never_reaches_the_database() {
        let two = TwoReplicas::new();
        // A loopback answer: a call that passes the gate is refused at the address screen.
        two.net.answer(DB_HOST, &[&["127.0.0.1"]]);
        let approver = Approver::new(3);
        let at = address(1, 7, 1);
        let password = key();
        let fields: [TestField<'_>; 3] = [
            ("database", "Database", FieldType::Text, None),
            ("password", "Password", FieldType::Password, Some(&password)),
            ("username", "User", FieldType::Username, None),
        ];
        let mut plain = form(&fields, LOGIN_RULES, two.now());
        plain.binding.hosts = vec![DB_HOST.into()];
        plain.binding.ports = vec![5432];
        plain.binding.database = Some("app".into());
        plain.signed_gates = Some(approver.gates(&["destroy_data"]));
        let sealed = seal_active(&two, &two.a, at, &plain).await;
        let call = |n: u64, user: &str| {
            let fields = json!({ "database": "app", "username": user });
            let mut call = form_call(n, two.now(), at, &sealed, ("GET", URL), &fields);
            call["connection"]["kind"] = json!("sql");
            call["connection"]["hosts"] = json!([DB_HOST]);
            call["connection"]["ports"] = json!([5432]);
            call["request"] = json!({ "dialect": "postgres", "sql": "DROP TABLE accounts" });
            call
        };
        let approval = |call: &Value| {
            let canonical = bma_canon::sql_request(
                &context_of(call, Some(&["database", "username"])),
                "postgres://db.example.com:5432/app",
                "DROP TABLE accounts",
                &[],
                None,
            );
            proof_of(&approver, &canonical.unwrap())
        };

        // Approved as the tenant's own role, sent as another one.
        let mut swapped = call(1, "tenant_b");
        swapped["approval"] = approval(&call(1, "tenant_a"));
        assert_eq!(refused(&two.a, &swapped).await, mismatch());
        let lookups = || two.net.lookups.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(lookups(), 0, "the database's address was looked up");

        // As approved, it passes the gate and stops at the address screen.
        let mut approved = call(2, "tenant_a");
        approved["approval"] = approval(&approved);
        let (code, _) = refused(&two.b, &approved).await;
        assert_eq!(code, "X_HOST_PRIVATE_ADDRESS");
        assert_eq!(lookups(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_value_the_agent_placed_in_an_undigested_header_is_covered_too() {
        let two = TwoReplicas::new();
        let approver = Approver::new(3);
        let api = two
            .upstream("api.example.com", BOUND_IP, |_| reply(200, &[], b"ok"))
            .await;
        let at = address(1, 7, 1);
        // No rule reads `tenant`: the agent's own `{{tenant}}` puts it in a `proxy-` header, which the
        // header digest leaves out. The request names the value all the same, and the header is not
        // sent: nothing arrives that no hash covers.
        let plain = tenant_form(&two, KEY_RULES, &approver);
        let sealed = seal_active(&two, &two.a, at, &plain).await;
        let call = |n: u64, tenant: &str| {
            let fields = json!({ "tenant": tenant });
            let mut call = form_call(n, two.now(), at, &sealed, ("POST", URL), &fields);
            call["request"]["headers"] = json!([["proxy-tenant", "{{tenant}}"]]);
            call
        };
        let approval = |call: &Value| form_proof(&approver, call, &["tenant"]);
        let mut swapped = call(1, "tenant-b");
        swapped["approval"] = approval(&call(1, "tenant-a"));
        assert_eq!(refused(&two.a, &swapped).await, mismatch());
        assert!(api.requests().is_empty(), "a refused call reached the API");
        let mut approved = call(2, "tenant-a");
        approved["approval"] = approval(&approved);
        let result = two.a.exec(&approved).await;
        assert_eq!(result["status"], "ok", "{result}");
        assert_eq!(api.requests()[0].header("proxy-tenant"), None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_sealed_value_or_length_changes_the_hash() {
        let mut hashes = Vec::new();
        for (n, words) in [
            (7u64, &["short", "words"][..]),
            (8, &["a", "longer", "row", "of", "words"]),
        ] {
            // The same item in a world of its own, so only the sealed value differs.
            let two = TwoReplicas::new();
            let _api = two
                .upstream("api.example.com", BOUND_IP, |_| reply(200, &[], b"ok"))
                .await;
            let at = address(1, 7, 1);
            let value = made_up(words, 1);
            let fields: [TestField<'_>; 2] = [
                ("api_key", "API key", FieldType::Token, Some(&value)),
                ("tenant", "Tenant", FieldType::Text, None),
            ];
            let plain = form(&fields, TENANT_RULES, two.now());
            let sealed = seal_active(&two, &two.a, at, &plain).await;
            let row = json!({ "tenant": "tenant-a" });
            let mut call = form_call(n, two.now(), at, &sealed, ("GET", URL), &row);
            call["nonce"] = json!("AAECAwQFBgcICQoLDA0ODw");
            let result = two.a.exec(&call).await;
            assert_eq!(result["status"], "ok", "{result}");
            hashes.push(result["request_hash"].clone());
        }
        assert!(hashes[0].is_string());
        assert_eq!(hashes[0], hashes[1]);
    }
}
