//! Device statements over the tunnel, handed to `bma_approval::change` (`105/05` step 10).
//!
//! | `t` | Body | Rule |
//! |---|---|---|
//! | `gate.change` | a `SignedGateChange` (`statement`, `signatures`, `replacement`) | signed by a pinned `high` key, `rev` up, hashes match |
//! | `gate.change` | `{ "gates": <GateSet> }` | unsigned: additive only |
//! | `approver.add`, `resume` | anything | `X_HELPER_KEY_NOT_PINNED` until `108/08` |
//! | `approver.revoke` | `{ "device": … }` | unsigned: suspends the pin, it can only deny |
//!
//! An applied gate change is saved compare-and-swap (`TrustDir::replace_gates`) and answered with
//! its `rev` and SHA-256; a `status` frame follows at once.

use bma_approval::change::{
    CloudApproverChange, Enrolment, GateStatus, SignedGateChange, apply_cloud_approver,
    apply_signed, apply_unsigned,
};
use bma_approval::sealed::Opened;
use bma_approval::{GateSet, Pins};
use bma_broker::Refusal;
use bma_capability::Json;
use bma_resolve::Clock;
use bma_types::Code;
use serde::Deserialize;
use serde_json::Value;

use crate::enrolment::EnrolmentCtx;
use crate::exec::SystemClock;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unsigned {
    gates: GateSet,
}

fn from_approval(refusal: bma_approval::Refusal) -> Refusal {
    match refusal.reason {
        Some(reason) => Refusal::from(refusal.code).with_meta("reason", reason.as_str()),
        None => Refusal::from(refusal.code),
    }
}

fn status_json(status: &GateStatus) -> Result<Json, Refusal> {
    match serde_json::to_value(status) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(Refusal::from(Code::HelperGateSignature)),
    }
}

/// `gate.change`.
///
/// # Errors
///
/// `X_HELPER_GATE_SIGNATURE` for anything short of every rule, or a stored set that moved.
pub fn gate_change(ctx: &EnrolmentCtx, body: Json) -> Result<Json, Refusal> {
    let refused = || Refusal::from(Code::HelperGateSignature);
    let trust = ctx.trust();
    let dir = trust.dir();
    let stored = dir
        .load_gates(trust.key(), trust.ledger())
        .map_err(|_| refused())?;
    // A set on disk only: every change after enrolment is compare-and-swap on it.
    let Opened::Ok(current) = stored else {
        return Err(refused());
    };
    let body = Value::Object(body);
    let next = if body.get("statement").is_some() {
        let change: SignedGateChange = serde_json::from_value(body).map_err(|_| refused())?;
        let gate = trust.gate();
        let pins = gate.pins().ok_or_else(refused)?;
        let org = ctx.org.to_string();
        // A statement names helpers by the SHA-256 of their identity key.
        let helper = ctx.identity().id();
        let enrolment = Enrolment {
            helper: &helper,
            org: &org,
        };
        let now = SystemClock.now();
        apply_signed(&current, &change, pins, enrolment, trust.ledger(), now)
            .map_err(from_approval)?
    } else {
        let unsigned: Unsigned = serde_json::from_value(body).map_err(|_| refused())?;
        apply_unsigned(&current, &unsigned.gates).map_err(from_approval)?
    };
    if next != current {
        dir.replace_gates(trust.key(), trust.ledger(), &current, &next)
            .map_err(|_| refused())?;
        crate::hello::send_status(ctx);
    }
    status_json(&GateStatus::of(&next))
}

/// `approver.add`, `approver.revoke`, `resume`.
///
/// # Errors
///
/// `X_HELPER_KEY_NOT_PINNED` for an add or a resume; `X_HELPER_UNSUPPORTED` for a revoke body
/// that is not `{ device }`; `X_HELPER_GATE_SIGNATURE` when the pin file cannot be changed.
pub fn approver(ctx: &EnrolmentCtx, t: &str, body: Json) -> Result<Json, Refusal> {
    let change = match t {
        "approver.add" => CloudApproverChange::Add {
            statement: Value::Object(body),
        },
        "resume" => CloudApproverChange::Resume {
            statement: Value::Object(body),
        },
        _ => {
            #[derive(Deserialize)]
            struct Revoke {
                device: String,
            }
            let revoke: Revoke = serde_json::from_value(Value::Object(body))
                .map_err(|_| Refusal::from(Code::HelperUnsupported))?;
            CloudApproverChange::Revoke {
                device: revoke.device,
            }
        }
    };
    let trust = ctx.trust();
    let refused = || Refusal::from(Code::HelperGateSignature);
    let current: Pins = match trust.dir().load_pins(trust.key(), trust.ledger()) {
        Ok(Opened::Ok(pins)) => pins,
        _ => return Err(refused()),
    };
    let mut next = current.clone();
    let changed = apply_cloud_approver(&mut next, &change).map_err(from_approval)?;
    if changed {
        trust
            .dir()
            .replace_pins(trust.key(), trust.ledger(), &current, &next)
            .map_err(|_| refused())?;
        crate::hello::send_status(ctx);
    }
    let mut answer = Json::new();
    answer.insert("changed".to_owned(), Value::Bool(changed));
    Ok(answer)
}
