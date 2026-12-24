//! Who a `bma.task-scope.v1` covers: exactly one of a run and a client, in the scope's own org and
//! class. A statement of another shape is refused before its signatures count.

#![cfg(test)]

mod support;

use bma_approval::proof::ProofKind;
use bma_approval::sealed::Opened;
use bma_approval::{ApprovalProof, Gate, GateSet, Reason, Refusal, Tier, Verdict};
use serde_json::{Value, json};
use support::{
    Approver, CONNECTION, NOW, ORG, PROJECT, RUN, call, ledger, payment_facts, pins, post_with,
    sql_facts, statement,
};

const NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAA";
const OTHER: &str = "0192f0c0-9999-7000-8000-000000000009";
const CLIENT: &str = "https://client.example.com/client.json";

fn scope(edit: impl FnOnce(&mut serde_json::Map<String, Value>)) -> String {
    let mut value = json!({
        "t": "bma.task-scope.v1", "org": ORG, "iat": NOW - 60, "exp": NOW + 3600,
        "nonce": "AAECAwQFBgcICQoLDA0ODw", "project": PROJECT, "connection": CONNECTION,
        "class": "destroy_data", "methods": ["POST"], "host": "api.example.com",
        "maxUses": 2, "rule": "destroy.sql",
    });
    edit(value.as_object_mut().unwrap());
    statement(&value)
}

/// What the gate says of one destructive statement by `client`, released by `text` signed by a key
/// of tier `tier`.
fn outcome(name: &str, text: &str, tier: Tier, client: Option<&str>) -> Result<Verdict, Refusal> {
    let ana = Approver::new(1, "ana");
    let gate = Gate::new(
        Opened::Ok(pins(&[(&ana, tier)])),
        Opened::Ok(GateSet::builtin()),
    );
    let request = post_with(b"DELETE FROM users", NONCE);
    let proof = ApprovalProof {
        v: 1,
        kind: ProofKind::Task,
        canonical: request.canonical_text().unwrap(),
        statement: Some(text.to_owned()),
        signatures: vec![ana.p256(text.as_bytes())],
        quorum: 1,
    };
    let facts = if text.contains("payment") {
        payment_facts()
    } else {
        sql_facts("destructive", "DELETE")
    };
    let mut context = call(&request, &facts, Some(&proof));
    context.client = client;
    let (ledger, _) = ledger(name);
    gate.check(&context, &ledger, NOW)
}

#[test]
fn a_scope_bound_to_a_client_releases_that_clients_calls_only() {
    let text = scope(|v| {
        v.insert("client".to_owned(), json!(CLIENT));
    });
    assert!(outcome("client-same", &text, Tier::Low, Some(CLIENT)).is_ok());
    for (name, client) in [
        (
            "client-other",
            Some("https://other.example.com/client.json"),
        ),
        ("client-none", None),
    ] {
        assert_eq!(
            outcome(name, &text, Tier::Low, client),
            Err(Refusal::approval(Reason::HashMismatch)),
            "{name}"
        );
    }
}

#[test]
fn a_scope_of_another_org_or_class_is_a_hash_mismatch() {
    for (member, value) in [("org", OTHER), ("class", "production_deploy")] {
        let text = scope(|v| {
            v.insert("run".to_owned(), json!(RUN));
            v.insert(member.to_owned(), json!(value));
        });
        assert_eq!(
            outcome("scope-elsewhere", &text, Tier::Low, None),
            Err(Refusal::approval(Reason::HashMismatch)),
            "{member}"
        );
    }
}

/// The statement itself is malformed: nothing it could release, whoever signed it.
#[test]
fn a_scope_that_names_both_or_neither_or_uses_out_of_range_is_a_bad_signature() {
    let run = |v: &mut serde_json::Map<String, Value>| {
        v.insert("run".to_owned(), json!(RUN));
    };
    let texts = [
        ("neither", scope(|_| {})),
        (
            "both",
            scope(|v| {
                run(v);
                v.insert("client".to_owned(), json!(CLIENT));
            }),
        ),
        (
            "no uses",
            scope(|v| {
                run(v);
                v.insert("maxUses".to_owned(), json!(0));
            }),
        ),
        (
            "too many uses",
            scope(|v| {
                run(v);
                v.insert("maxUses".to_owned(), json!(501));
            }),
        ),
    ];
    for (name, text) in &texts {
        assert_eq!(
            outcome("scope-shape", text, Tier::Low, Some(CLIENT)),
            Err(Refusal::approval(Reason::BadSignature)),
            "{name}"
        );
    }
    let most = scope(|v| {
        run(v);
        v.insert("maxUses".to_owned(), json!(500));
    });
    assert!(outcome("scope-most", &most, Tier::Low, None).is_ok());
}

/// No scope releases a payment, so the answer asks for a proof of the request (`missing`) and not
/// for a stronger key on the scope.
#[test]
fn a_scope_offered_for_a_payment_is_missing_whatever_key_signed_it() {
    let text = scope(|v| {
        v.insert("run".to_owned(), json!(RUN));
        v.insert("class".to_owned(), json!("payment"));
        v.insert("rule".to_owned(), json!("payment.tagged"));
    });
    for tier in [Tier::Low, Tier::High] {
        assert_eq!(
            outcome("scope-payment", &text, tier, None),
            Err(Refusal::approval(Reason::Missing)),
            "{tier:?}"
        );
    }
}
