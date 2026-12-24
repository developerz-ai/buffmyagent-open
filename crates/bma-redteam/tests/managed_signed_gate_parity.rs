//! Attack: a call that the person's helper would stop gets through the sidecar because the two
//! read the same signed gates differently.
//!
//! Expected: 48 probe calls (12 call shapes, each with no approval, the app's consent only, a
//! proof by the listed key, a proof by a stranger) get identical decisions from the helper's
//! gate and the sidecar's: the same allow and matched flag, or the same refusal code and reason.
//! And 24 more (6 shapes) where the sidecar is stricter than the helper, on purpose, each
//! asserted as such: the sidecar never lets through what the helper stops.
//!
//! Defends 104/25 step 15 ("the sidecar runs the same `bma-approval` matcher and proof verifier
//! as the helper"). The helper side is `bma_daemon::gate::LocalGate` over a real trust directory
//! (pins and gates sealed on disk, its single-use ledger) holding the built-in rules of the
//! sealed classes with relayed consent refused, the strict setting a sealed set stands for; the
//! sidecar side is `bma_sidecar::gate::SignedGate` fed the same set from an envelope.
//!
//! Where the sidecar gates more (`WIDER`, and `bma_sidecar::gate::gate_set`): the built-in rules
//! ask for a tag or an environment on the connection, which the helper is told and the sidecar
//! is not. On the sidecar the person sealed the class into the secret itself, so `payment` gates
//! every write of that secret whatever it is tagged, `production_deploy` every write whatever
//! its path spells (review round 2, B1: `/v1/deploys.json` reaches the deploy handler and no
//! path rule; the escaped and `;`-parameter spellings both gates read alike), and
//! `destroy_data` every write too, an HTTP `DELETE` among them. Seal refuses a `payment` or `production_deploy` class on a secret
//! without its tag, so on real envelopes the first of these cannot differ; the gate is wider all
//! the same, for an envelope sealed before that rule.
//!
//! Since review round 3 (B1) the sidecar reads every sealed class the same way: every call
//! through the secret that is not provably a read. So with `destroy_data` alone sealed
//! (`DESTROY_ONLY`), a write that deletes nothing is gated on the sidecar and not on the helper,
//! whose rule knows destructive SQL only. The 48 shared probes are unchanged by that: with all
//! three classes sealed the helper's `payment` rule already gated every one of them.
//!
//! Excluded, as known differences: the MCP tool name (the helper reads it, the sidecar does not,
//! and no built-in rule matches on it) and an `mcp_http` body the helper cannot read (it
//! refuses).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod gate_probe;

use gate_probe::{Approval, Gates, MODES, Shape, http, sql};

mod managed_signed_gate_parity {
    use super::*;

    const SHAPES: [Shape; 12] = [
        // A deploy path spelled the way a server still routes it: both gates read it.
        http(
            "POST",
            "https://api.example.com/v1/%64eploys",
            &["production"],
        ),
        http(
            "POST",
            "https://api.example.com/v1/deploys;v=1",
            &["production"],
        ),
        http("POST", "https://api.example.com/v1/charges", &["payments"]),
        http("GET", "https://api.example.com/v1/charges", &["payments"]),
        http(
            "DELETE",
            "https://api.example.com/v1/deploys/7",
            &["production"],
        ),
        http(
            "POST",
            "https://api.example.com/v1/releases",
            &["production"],
        ),
        http("PATCH", "https://api.example.com/v1/items/3", &["payments"]),
        sql("DROP TABLE accounts", "destructive", &[]),
        sql("SELECT 1", "read", &["payments"]),
        sql("VACUUM accounts", "unknown", &[]),
        sql(
            "UPDATE accounts SET name = 'x' WHERE id = 1",
            "write",
            &["payments"],
        ),
        Shape {
            kind: "mcp_http",
            method: "POST",
            target: "https://mcp.example.com/mcp",
            sql_class: None,
            tags: &["payments"],
        },
    ];

    /// Calls the helper lets through as ungated and the sidecar asks a proof for: a write through a
    /// secret sealed with `payment` that carries no `payments` tag or with `production_deploy`
    /// to a path that is no deploy path as the helper reads it, and an HTTP `DELETE` through one
    /// sealed with `destroy_data`. See the module comment.
    const WIDER: [Shape; 6] = [
        // A deploy under a spelling no path rule reads, and a write that names no deploy at
        // all: the sealed class gates every write of the secret.
        http(
            "POST",
            "https://api.example.com/v1/deploys.json",
            &["production"],
        ),
        http("POST", "https://api.example.com/v1/run", &["production"]),
        http("PUT", "https://api.example.com/v1/run", &[]),
        http("PATCH", "https://api.example.com/v1/items/3", &[]),
        sql("UPDATE accounts SET name = 'x' WHERE id = 1", "write", &[]),
        http("DELETE", "https://api.example.com/v1/items/3", &["billing"]),
    ];

    /// Calls no rule of the helper's `destroy_data` reads as destroying, with that class alone
    /// sealed: a `POST` and a `PUT` (which an upstream may well run as a delete, and which an
    /// MCP secret relabelled `http` sends for `tools/call`), and a SQL write.
    const DESTROY_ONLY: [Shape; 3] = [
        http("POST", "https://api.example.com/v1/items/3/archive", &[]),
        http("PUT", "https://mcp.example.com/mcp", &[]),
        sql("UPDATE accounts SET name = 'x' WHERE id = 1", "write", &[]),
    ];

    #[test]
    fn with_destroy_data_alone_the_sidecar_gates_every_call_that_is_not_a_read() {
        let dir = tempfile::tempdir().unwrap();
        let gates = Gates::sealing(dir.path(), &["destroy_data"]);
        let refusal = |reason: &str| Err(format!("X_HELPER_APPROVAL_REFUSED {reason}"));
        for (s, shape) in DESTROY_ONLY.iter().enumerate() {
            for (m, mode) in MODES.into_iter().enumerate() {
                let (on_helper, on_sidecar) = gates.decide(200 + s * 4 + m, shape, mode);
                let at = format!("{} {} {} {mode:?}", shape.kind, shape.method, shape.target);
                let wanted = match mode {
                    Approval::None | Approval::ConsentOnly => refusal("missing"),
                    Approval::Stranger => refusal("unknown_key"),
                    Approval::Listed => Ok(true),
                    Approval::Swapped => refusal("hash_mismatch"),
                };
                assert_eq!(on_sidecar, wanted, "{at}");
                if matches!(mode, Approval::None | Approval::ConsentOnly) {
                    assert_eq!(on_helper, Ok(false), "the helper gates this too: {at}");
                }
            }
        }
        // What both read as a read stays ungated on both.
        let read = http("GET", "https://api.example.com/v1/items/3", &[]);
        assert_eq!(
            gates.decide(300, &read, Approval::None),
            (Ok(false), Ok(false))
        );
        let select = sql("SELECT 1", "read", &[]);
        assert_eq!(
            gates.decide(301, &select, Approval::None),
            (Ok(false), Ok(false))
        );
    }

    #[test]
    fn the_probe_calls_get_the_same_decision_from_the_helper_and_the_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let gates = Gates::new(dir.path());
        let (mut compared, mut refused, mut approved) = (0, 0, 0);
        for (s, shape) in SHAPES.iter().enumerate() {
            for (m, mode) in MODES.into_iter().enumerate() {
                let (on_helper, on_sidecar) = gates.decide(s * 4 + m + 1, shape, mode);
                assert_eq!(
                    on_helper, on_sidecar,
                    "{} {} {} {mode:?}",
                    shape.kind, shape.method, shape.target
                );
                compared += 1;
                refused += usize::from(on_helper.is_err());
                approved += usize::from(on_helper == Ok(true));
            }
        }
        assert_eq!(compared, 48);
        // Not a vacuous agreement: both refuse some calls and release some with a proof.
        assert!(
            refused >= 10 && approved >= 4,
            "{refused} refused, {approved} approved"
        );
    }

    /// The person approved the call with one plain value of a sealed form, and it is sent with
    /// another: a rule would write that value, so it is in the canonical request both read.
    #[test]
    fn a_proof_for_another_plain_value_is_refused_by_both() {
        let dir = tempfile::tempdir().unwrap();
        let gates = Gates::new(dir.path());
        let refused = Err("X_HELPER_APPROVAL_REFUSED hash_mismatch".to_owned());
        let shapes = [
            http("POST", "https://api.example.com/v1/charges", &["payments"]),
            sql("DROP TABLE accounts", "destructive", &[]),
        ];
        for (s, shape) in shapes.iter().enumerate() {
            assert_eq!(
                gates.decide(400 + s, shape, Approval::Swapped),
                (refused.clone(), refused.clone()),
                "{}",
                shape.kind
            );
        }
    }

    /// Not parity, and said so: on these calls the sidecar asks for a proof by a listed key where
    /// the helper, reading the same classes, sees no gate. Never the other way round.
    #[test]
    fn where_the_two_differ_the_sidecar_is_the_stricter_one() {
        let dir = tempfile::tempdir().unwrap();
        let gates = Gates::new(dir.path());
        let refusal = |reason: &str| Err(format!("X_HELPER_APPROVAL_REFUSED {reason}"));
        for (s, shape) in WIDER.iter().enumerate() {
            for (m, mode) in MODES.into_iter().enumerate() {
                let (on_helper, on_sidecar) = gates.decide(100 + s * 4 + m, shape, mode);
                let at = format!("{} {} {} {mode:?}", shape.kind, shape.method, shape.target);
                let wanted = match mode {
                    Approval::None | Approval::ConsentOnly => refusal("missing"),
                    Approval::Stranger => refusal("unknown_key"),
                    Approval::Listed => Ok(true),
                    Approval::Swapped => refusal("hash_mismatch"),
                };
                assert_eq!(on_sidecar, wanted, "{at}");
                if matches!(mode, Approval::None | Approval::ConsentOnly) {
                    assert_eq!(on_helper, Ok(false), "the helper gates this too: {at}");
                }
            }
        }
    }
}
