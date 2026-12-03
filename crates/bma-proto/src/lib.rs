//! The helper message protocol, version 1: what rides inside every device tunnel `frame`.
//!
//! - [`Envelope`]: `{ p: "bma.helper", v: 1, t, body }`, one per tunnel frame, and [`Reply`],
//!   `{ p, v, t: "<t>.result", ok, code, cause, body }`, the answer to a node `request`.
//! - [`decode`]: the versioning rules. A frame is accepted, refused with a [`Reply`], or dropped
//!   and counted ([`Drops`]).
//! - [`registry`]: every message type, its direction and the slice that owns its body.
//! - [`size`]: the frame budget, inline limit and deadlines. [`chunk`]: large requests over many
//!   frames, reassembled in memory under fixed caps.
//! - [`messages`]: the bodies this protocol defines itself. A plan that adds a message type adds
//!   its own file there and its row in the registry, and owns its body.
//! - [`schema`]: the JSON Schema, generated from these types and committed as
//!   `proto/helper.v1.schema.json`.
//!
//! The tunnel (`bma-tunnel`) moves JSON and knows nothing of this layer. Offline and timeout are
//! the tunnel's and never reach it.

pub mod chunk;
mod decode;
mod envelope;
pub mod messages;
pub mod registry;
pub mod schema;
pub mod size;

pub use decode::{DecodeOutcome, DropReason, Drops, Policy, decode, decode_text};
pub use envelope::{Envelope, PROTOCOL, Protocol, Reply, VERSION, cause_of};
