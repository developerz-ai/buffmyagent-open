//! Trust roots on the executor (`105/05`): the crate that makes "a forged cloud approval does not
//! run" true. Files and messages in, decisions out; no clock and no I/O in the core (the time and
//! the single-use ledger are arguments).
//!
//! | Module | Holds |
//! |---|---|
//! | [`pins`] | The pin store: approver keys by tier, tombstones, cloud suspends |
//! | [`gates`] | The local gate set and the built-in human-required rules |
//! | [`matcher`], [`facts`], [`glob`] | Match language v1 (`106/01`) and what a rule may read |
//! | [`proof`], [`approvers`], [`webauthn`], [`sig`], [`statement`] | `ApprovalProof` verification |
//! | [`check`] | The gate check an executor runs before it sends a request |
//! | [`ledger`], [`consumed`] | Single use: the ledger trait and `consumed.redb`, which survives restart |
//! | [`change`] | Gate and approver changes arriving over the tunnel |
//! | [`sealed`], [`store`], [`local`] | `pins.json` and `gates.json` on disk, and the local commands |
//!
//! The browser build (wasm32, 104/23) has no files: `consumed`, `store` and `local` are native
//! only, and the extension's core passes its own ledger to [`Gate::check`].
//!
//! Who owns which bytes: the canonical request is `102/04`'s (`bma-canon`); `ApprovalProof`,
//! `bma.task-scope.v1`, `bma.gate-change.v1` and match language v1 are `106/01`'s; the device
//! statements and QR pairing are `108/01`'s, and `108/08` adds them to this crate.

pub mod approvers;
#[cfg(not(target_arch = "wasm32"))]
mod before;
pub mod change;
pub mod check;
#[cfg(not(target_arch = "wasm32"))]
pub mod consumed;
pub mod encoding;
mod eval;
pub mod facts;
pub mod file_keys;
pub mod gates;
pub mod glob;
pub mod ledger;
#[cfg(not(target_arch = "wasm32"))]
pub mod local;
pub mod matcher;
pub mod pins;
pub mod proof;
pub mod reason;
pub mod sealed;
pub mod sig;
pub mod statement;
#[cfg(not(target_arch = "wasm32"))]
pub mod store;
pub mod webauthn;

pub use check::{CallContext, Consent, Gate, Verdict};
pub use facts::Facts;
pub use gates::{ConsentFromCloud, GateRule, GateSet, Level};
pub use ledger::{Consumption, Ledger};
pub use pins::{Pin, PinKey, Pins, Tier};
pub use proof::ApprovalProof;
pub use reason::{Reason, Refusal};
