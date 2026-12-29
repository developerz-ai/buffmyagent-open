//! Types shared by every crate in the workspace, so no crate passes a bare `String` or `u128`
//! where an identifier or a refusal code is meant.
//!
//! - [`Code`]: the one list of refusal codes. Every refusal maps to one.
//! - [`OrgId`], [`ConnectionId`], [`ItemId`], [`RequestId`]: UUID identifiers.
//! - [`ProjectRef`]: a project as it is written on the wire, `<org>/<project>`.
//! - [`name_as_read`]: a header's name as servers read it.
//! - [`BasicKey`]: which half of a `user:password` pair is the key.
//! - [`contain`]: what a panic ends.

mod basic_key;
mod code;
pub mod contain;
mod header;
mod id;
mod project_ref;

pub use basic_key::BasicKey;
pub use code::{Code, UnknownCode};
pub use header::name_as_read;
pub use id::{ConnectionId, IdError, ItemId, OrgId, RequestId};
pub use project_ref::{ProjectRef, ProjectRefError};
