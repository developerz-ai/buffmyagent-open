//! `bma.task-scope.v1`: one approver releases up to `maxUses` requests inside a scope, never past
//! the statement's own `exp`, never for a payment, a high-risk rule or a quorum above one.

#![cfg(test)]

mod support;

use bma_approval::proof::ProofKind;
use bma_approval::sealed::Opened;
use bma_approval::{ApprovalProof, Gate, GateSet, Reason, Refusal, Tier};
use bma_canon::CanonicalRequest;
use serde_json::{Value, json};
use support::{
    Approver, CONNECTION, NOW, ORG, PROJECT, RUN, call, ledger, payment_facts, pins, post_with,
    sql_facts, statement,
};

fn scope(edit: impl FnOnce(&mut Value)) -> String {
    let mut value = json!({
        "t": "bma.task-scope.v1", "org": ORG, "iat": NOW - 60, "exp": NOW + 3600,
        "nonce": "AAECAwQFBgcICQoLDA0ODw", "project": PROJECT, "connection": CONNECTION,
        "run": RUN, "class": "destroy_data", "methods": ["POST"], "host": "api.example.com",
        "maxUses": 2, "rule": "destroy.sql",
    });
    edit(&mut value);
    statement(&value)
}

fn task_proof(by: &Approver, text: &str, request: &CanonicalRequest) -> ApprovalProof {
    ApprovalProof {
        v: 1,
        kind: ProofKind::Task,
        canonical: request.canonical_text().unwrap(),
        statement: Some(text.to_owned()),
        signatures: vec![by.p256(text.as_bytes())],
        quorum: 1,
    }
}

fn gate(ana: &Approver) -> Gate {
    Gate::new(
        Opened::Ok(pins(&[(ana, Tier::High)])),
        Opened::Ok(GateSet::builtin()),
    )
}

const NONCES: [&str; 3] = [
    "AAAAAAAAAAAAAAAAAAAAAA",
    "AQAAAAAAAAAAAAAAAAAAAA",
    "AgAAAAAAAAAAAAAAAAAAAA",
];

#[test]
fn a_task_scope_releases_up_to_max_uses() {
    let ana = Approver::new(1, "ana");
    let text = scope(|_| {});
    let facts = sql_facts("destructive", "DELETE");
    let (ledger, _) = ledger("task-uses");
    for (index, nonce) in NONCES.iter().enumerate() {
        let request = post_with(b"DELETE FROM users", nonce);
        let proof = task_proof(&ana, &text, &request);
        let mut context = call(&request, &facts, Some(&proof));
        let exec_id = format!("01JABCDEFGHJKMNPQRSTVWXYZ{index}");
        context.exec_id = &exec_id;
        let verdict = gate(&ana).check(&context, &ledger, NOW);
        if index < 2 {
            assert!(verdict.is_ok(), "use {index}");
        } else {
            assert_eq!(verdict, Err(Refusal::approval(Reason::Replayed)));
        }
    }
}

#[test]
fn an_expired_task_statement_with_uses_left_is_expired() {
    let ana = Approver::new(1, "ana");
    let text = scope(|v| {
        v["iat"] = json!(NOW - 4000);
        v["exp"] = json!(NOW - 121);
    });
    let request = post_with(b"DELETE FROM users", NONCES[0]);
    let facts = sql_facts("destructive", "DELETE");
    let (ledger, _) = ledger("task-expired");
    let proof = task_proof(&ana, &text, &request);
    assert_eq!(
        gate(&ana).check(&call(&request, &facts, Some(&proof)), &ledger, NOW),
        Err(Refusal::approval(Reason::Expired))
    );
}

#[test]
fn a_task_statement_offered_for_a_payment_is_refused() {
    let ana = Approver::new(1, "ana");
    let text = scope(|v| {
        v["class"] = json!("payment");
        v["rule"] = json!("payment.tagged");
    });
    let request = post_with(b"{}", NONCES[0]);
    let (ledger, _) = ledger("task-payment");
    let proof = task_proof(&ana, &text, &request);
    assert_eq!(
        gate(&ana).check(
            &call(&request, &payment_facts(), Some(&proof)),
            &ledger,
            NOW
        ),
        Err(Refusal::approval(Reason::Missing))
    );
}

#[test]
fn a_request_outside_the_scope_is_a_hash_mismatch() {
    let ana = Approver::new(1, "ana");
    let facts = sql_facts("destructive", "DELETE");
    let edits: [fn(&mut Value); 6] = [
        |v| v["project"] = json!("0192f0c0-9999-7000-8000-000000000009"),
        |v| v["connection"] = json!("0192f0c0-9999-7000-8000-000000000009"),
        |v| v["run"] = json!("0192f0c0-9999-7000-8000-000000000009"),
        |v| v["methods"] = json!(["GET"]),
        |v| v["host"] = json!("other.example.com"),
        |v| v["rule"] = json!("destroy.other"),
    ];
    for (index, edit) in edits.into_iter().enumerate() {
        let request = post_with(b"DELETE FROM users", NONCES[0]);
        let proof = task_proof(&ana, &scope(edit), &request);
        let (ledger, _) = ledger(&format!("task-outside-{index}"));
        assert_eq!(
            gate(&ana).check(&call(&request, &facts, Some(&proof)), &ledger, NOW),
            Err(Refusal::approval(Reason::HashMismatch)),
            "edit {index}"
        );
    }
}

#[test]
fn a_malformed_or_overlong_statement_is_a_bad_signature() {
    let ana = Approver::new(1, "ana");
    let facts = sql_facts("destructive", "DELETE");
    let request = post_with(b"DELETE FROM users", NONCES[0]);
    let texts = [
        scope(|v| v["exp"] = json!(NOW + 30_000)),
        scope(|v| v["unknown"] = json!(true)),
        scope(|v| v.as_object_mut().unwrap().remove("t").map(|_| ()).unwrap()),
        // Not its own canonical form.
        scope(|_| {}).replace("{\"class\"", "{ \"class\""),
    ];
    for (index, text) in texts.iter().enumerate() {
        let proof = task_proof(&ana, text, &request);
        let (ledger, _) = ledger(&format!("task-malformed-{index}"));
        assert_eq!(
            gate(&ana).check(&call(&request, &facts, Some(&proof)), &ledger, NOW),
            Err(Refusal::approval(Reason::BadSignature)),
            "text {index}"
        );
    }
}

#[test]
fn a_task_scope_does_not_release_a_call_a_second_rule_also_gates() {
    let ana = Approver::new(1, "ana");
    let text = scope(|_| {});
    let mut set = GateSet::builtin();
    let mut second = set
        .rules
        .iter()
        .find(|r| r.id == "destroy.sql")
        .unwrap()
        .clone();
    second.id = "destroy.sql-twice".to_owned();
    set.rules.push(second);
    let gate = Gate::new(Opened::Ok(pins(&[(&ana, Tier::High)])), Opened::Ok(set));
    let request = post_with(b"DELETE FROM users", NONCES[0]);
    let facts = sql_facts("destructive", "DELETE");
    let (ledger, _) = ledger("task-two-rules");
    let proof = task_proof(&ana, &text, &request);
    assert_eq!(
        gate.check(&call(&request, &facts, Some(&proof)), &ledger, NOW),
        Err(Refusal::approval(Reason::Missing))
    );
}

#[test]
fn a_task_statement_issued_in_the_future_is_refused() {
    let ana = Approver::new(1, "ana");
    let text = scope(|v| {
        v["iat"] = json!(NOW + 600);
        v["exp"] = json!(NOW + 3600);
    });
    let request = post_with(b"DELETE FROM users", NONCES[0]);
    let facts = sql_facts("destructive", "DELETE");
    let (ledger, _) = ledger("task-future");
    let proof = task_proof(&ana, &text, &request);
    assert_eq!(
        gate(&ana).check(&call(&request, &facts, Some(&proof)), &ledger, NOW),
        Err(Refusal::approval(Reason::Expired))
    );
}
