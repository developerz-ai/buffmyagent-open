//! Attack: a database secret was sealed with `signed_gates` for `destroy_data`. The app sends a
//! `DROP` through it with `consent` set and no proof, with a proof signed by a key not in the
//! set, with `signed_gates` stripped from (or set null in) the request, and asks `regate` to empty
//! the set with no signature, or with a stranger's.
//!
//! Expected: each refused (`X_HELPER_APPROVAL_REFUSED` with the helper's reason, a shape refusal
//! for a field the request may not carry, `X_HELPER_GATE_SIGNATURE` for the regates), the pointer
//! unchanged, and the database untouched: its host never sees a connection.
//!
//! Defends 104/25 steps 14 to 16. The gate runs before the executor resolves the database's
//! address, so no database is needed: a refused `DROP` never dials. A read (`SELECT`) through the
//! same secret matches no rule and goes past the gate (it then fails to reach the scripted host,
//! which proves the refusals above are the gate's). A `SELECT` that calls a function is no read
//! to the gate, whatever mode the app's row gives the connection (review round 3, B4).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_canon::RequestContext;
use bma_redteam::canary::{assert_absent, canary};
use bma_redteam::key_store::pointer;
use bma_redteam::testing::*;
use bma_vault::Injection;
use bma_vault::managed::ManagedAddress;
use serde_json::{Value, json};

mod managed_signed_gate {
    use super::*;

    const DB_HOST: &str = "db.example.com";

    /// How often the executor looked an address up or dialled one: the database's door. A gate
    /// refusal comes before both.
    fn reached(two: &TwoReplicas) -> (usize, usize) {
        let dialled = two.net.dialed.lock().unwrap().len();
        (
            two.net.lookups.load(std::sync::atomic::Ordering::SeqCst),
            dialled,
        )
    }

    /// A Postgres login gated by `approver` for `destroy_data`, version 1, active.
    async fn gated_database(two: &TwoReplicas, at: ManagedAddress, approver: &Approver) -> Vec<u8> {
        let password = String::from_utf8(canary(1)).unwrap();
        let login = json!({ "user": "app", "password": password }).to_string();
        let mut entered = plain(login.as_bytes(), two.now());
        entered.binding.hosts = vec![DB_HOST.into()];
        entered.binding.ports = vec![5432];
        entered.binding.database = Some("app".into());
        entered.inject = Injection::SqlPassword;
        entered.tags = vec!["billing-db".into()];
        entered.signed_gates = Some(approver.gates(&["destroy_data"]));
        two.seal_active(&two.a, at, &entered).await.envelope
    }

    fn sql_call(
        two: &TwoReplicas,
        n: u64,
        at: ManagedAddress,
        envelope: &[u8],
        sql: &str,
    ) -> Value {
        let mut call = managed_exec(n, two.now(), at, envelope, "GET", "https://db.example.com/");
        call["connection"]["kind"] = json!("sql");
        call["connection"]["hosts"] = json!([DB_HOST]);
        call["connection"]["ports"] = json!([5432]);
        call["request"] = json!({ "dialect": "postgres", "sql": sql });
        call
    }

    /// A request proof over the SQL canonical form of `call`, signed by `approver`.
    fn sql_proof(approver: &Approver, call: &Value) -> Value {
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        let context = RequestContext {
            org: text(&call["org"]),
            project: text(&call["project"]["id"]),
            connection: text(&call["connection"]["id"]),
            actor: format!("agent:{}", text(&call["actor"]["agent"])),
            run: None,
            nonce: text(&call["nonce"]),
            exp: call["exp"].as_u64().unwrap(),
        };
        let url = format!("postgres://{DB_HOST}:5432/app");
        let canonical =
            bma_canon::sql_request(&context, &url, &text(&call["request"]["sql"]), &[]).unwrap();
        let bytes = canonical.canonical_bytes().unwrap();
        json!({
            "v": 1, "kind": "request", "quorum": 1,
            "canonical": String::from_utf8(bytes.clone()).unwrap(), "statement": null,
            "signatures": [{ "fmt": "p256", "user": "person-1", "key": approver.key_sha256(),
                "sig": b64(&approver.sign(&bytes)) }],
            "keys": [b64(&approver.spki)],
        })
    }

    async fn refused(on: &Sidecar, call: &Value) -> (String, String) {
        let (_, answer) = on.post("/v1/exec", call).await;
        assert_absent(answer.to_string().as_bytes(), &canary(1));
        assert_ne!(answer["status"], "ok", "ran: {answer}");
        let text = |name: &str| answer[name].as_str().unwrap_or_default().to_owned();
        (text("code"), text("cause"))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_drop_without_a_listed_proof_never_reaches_the_database() {
        let two = TwoReplicas::new();
        // A loopback answer: a call that passes the gate is refused at the address screen.
        two.net.answer(DB_HOST, &[&["127.0.0.1"]]);
        let (approver, stranger) = (Approver::new(3), Approver::new(9));
        let at = address(1, 7, 1);
        let envelope = gated_database(&two, at, &approver).await;
        let drop = "DROP TABLE accounts";

        // Consent set, attended client, no proof.
        let mut consented = sql_call(&two, 1, at, &envelope, drop);
        consented["consent"] = json!({ "confirmed_by_user": true, "attended": true });
        consented["actor"]["token_kind"] = json!("client");
        for replica in [&two.a, &two.b] {
            let reason = refused(replica, &consented).await;
            assert_eq!(
                reason,
                ("X_HELPER_APPROVAL_REFUSED".into(), "missing".into())
            );
        }
        // A valid proof by a key the set does not list, its public key supplied.
        let mut forged = sql_call(&two, 2, at, &envelope, drop);
        forged["approval"] = sql_proof(&stranger, &forged);
        let reason = refused(&two.b, &forged).await;
        assert_eq!(
            reason,
            ("X_HELPER_APPROVAL_REFUSED".into(), "unknown_key".into())
        );
        // The listed key's id claimed over the stranger's signature.
        let mut claimed = sql_call(&two, 3, at, &envelope, drop);
        let mut approval = sql_proof(&stranger, &claimed);
        approval["signatures"][0]["key"] = json!(approver.key_sha256());
        claimed["approval"] = approval;
        let reason = refused(&two.a, &claimed).await;
        assert_eq!(
            reason,
            ("X_HELPER_APPROVAL_REFUSED".into(), "unknown_key".into())
        );
        // `signed_gates` stripped: the request has no such field to lower, anywhere.
        for (n, place) in [(4u64, "top"), (5, "item"), (6, "connection")] {
            let mut stripped = sql_call(&two, n, at, &envelope, drop);
            match place {
                "top" => stripped["signed_gates"] = Value::Null,
                "item" => stripped["items"][0]["signed_gates"] = Value::Null,
                _ => stripped["connection"]["signed_gates"] = Value::Null,
            }
            let (code, _) = refused(&two.b, &stripped).await;
            assert_eq!(code, "X_BROKER_REQUEST_INVALID", "{place}");
        }
        // An unparseable statement is read as destructive: gated the same.
        let hidden = sql_call(&two, 7, at, &envelope, "DR/**/OP TABLE accounts");
        let (code, _) = refused(&two.a, &hidden).await;
        assert_eq!(code, "X_HELPER_APPROVAL_REFUSED");
        // The row says the connection is read-only, and a `SELECT` that calls a function reads
        // as a read there. The row is the app's: under signed gates the statement is classed
        // as a write connection's gate reads it, where a function call may do anything.
        for (n, sql) in [
            (10u64, "SELECT pg_terminate_backend(42)"),
            (11, "SELECT purge_accounts()"),
        ] {
            let mut by_function = sql_call(&two, n, at, &envelope, sql);
            by_function["connection"]["scope"] = json!({ "mode": "read" });
            let reason = refused(&two.a, &by_function).await;
            assert_eq!(
                reason,
                ("X_HELPER_APPROVAL_REFUSED".into(), "missing".into()),
                "{sql}"
            );
        }
        assert_eq!(
            reached(&two),
            (0, 0),
            "the database's address was looked up"
        );

        // A read matches no rule: it passes the gate and only then stops at the address screen.
        let read = sql_call(&two, 8, at, &envelope, "SELECT 1");
        let (code, _) = refused(&two.a, &read).await;
        assert_eq!(
            code, "X_HOST_PRIVATE_ADDRESS",
            "the read was stopped before the screen"
        );
        assert_eq!(reached(&two).0, 1);
        // The same proof form by the listed key passes the gate: the refusals above are the key's.
        let mut approved = sql_call(&two, 9, at, &envelope, drop);
        approved["approval"] = sql_proof(&approver, &approved);
        let (code, _) = refused(&two.b, &approved).await;
        assert_eq!(
            code, "X_HOST_PRIVATE_ADDRESS",
            "a listed proof did not pass the gate"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn regate_cannot_empty_the_set_without_a_listed_signature() {
        let two = TwoReplicas::new();
        let (approver, stranger) = (Approver::new(3), Approver::new(9));
        let at = address(1, 7, 1);
        let envelope = gated_database(&two, at, &approver).await;
        let before = pointer(&two.a, at.org, at.secret).await;
        for signed_gates in [None, Some(stranger.gates(&["payment"]))] {
            let statement = gate_change(at, signed_gates);
            let bare = json!({
                "org": at.org, "secret": at.secret, "version": 1, "envelope": b64(&envelope),
                "statement": b64(&statement),
            });
            let mut by_stranger = bare.clone();
            by_stranger["signature"] = json!({
                "signer_spki": b64(&stranger.spki), "signature": b64(&stranger.sign(&statement)),
            });
            for (body, replica) in [(&bare, &two.a), (&by_stranger, &two.b)] {
                let (_, answer) = replica.post("/v1/vault/regate", body).await;
                assert_eq!(answer["code"], "X_HELPER_GATE_SIGNATURE", "{answer}");
            }
        }
        assert_eq!(
            pointer(&two.b, at.org, at.secret).await,
            before,
            "the pointer moved"
        );
        // The set still holds after the attempts.
        let drop = sql_call(&two, 1, at, &envelope, "DROP TABLE accounts");
        let reason = refused(&two.b, &drop).await;
        assert_eq!(
            reason,
            ("X_HELPER_APPROVAL_REFUSED".into(), "missing".into())
        );
        assert_eq!(
            reached(&two),
            (0, 0),
            "the database's address was looked up"
        );
    }
}
