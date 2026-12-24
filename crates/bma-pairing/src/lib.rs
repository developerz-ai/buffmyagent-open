//! Helper enrolment and pairing (`105/04`): how a helper joins one org and what it trusts after.
//!
//! | Module | Holds |
//! |---|---|
//! | [`phrase`] | The pairing digest and its four words, the 1024-word list |
//! | [`signed`] | The identity key and the `X-BMA-Signature` header of signed REST calls |
//! | [`answer`] | The person's answer and the state directory's slug rule |
//! | [`enrol`] | The sans-I/O enrolment client: calls to send, answers to check, what to pin |
//! | [`wire`] | Paths, the calls' bodies and the answers' shapes |
//! | [`schema`] | The answers as a JSON Schema, `proto/enrolment.v1.schema.json` |
//! | [`files`] | `enrolment.json` beside `pins.json` and `gates.json` in the state directory |
//!
//! Honest limit: pairing from the web trusts the page served at that moment. It protects against
//! a cloud compromised later, because keys are pinned; pairing from the phone app (plan 108) also
//! protects against one compromised at pairing time.

pub mod answer;
pub mod enrol;
pub mod files;
pub mod phrase;
pub mod schema;
pub mod signed;
pub mod wire;

pub use answer::{Answer, accept, is_org_slug};
pub use enrol::{Approved, Checked, Enrolment, Polled, Started};
pub use phrase::{PairingInput, digest, phrase};
pub use signed::IdentityKey;
