//! The signed update client (`105/16`). An update channel is a way to run code on every machine
//! that listens to it, so this crate trusts one thing: the root key compiled into the program.
//!
//! | Module | Holds |
//! |---|---|
//! | [`release`] | The root key, the product and the channel of this build |
//! | [`verify`], [`sshsig`], [`manifest`] | The chain from the root key to the hash of the program |
//! | [`updater`], [`keep_up`] | Looking at the channel, what is offered to this helper, the loop |
//! | [`stage`], [`trial`] | The new program beside the installed one, tried, then in its place |
//! | [`record`] | What is remembered between two looks |
//! | [`package`], [`doctor`] | Installs a package manager owns; what `doctor` says |
//!
//! The cloud has one message, `update.check`: look now. Its body is not read. What there is to
//! install, and from where, comes from the signed files alone.

pub mod doctor;
mod error;
pub mod keep_up;
pub mod manifest;
pub mod package;
pub mod record;
pub mod release;
mod source;
pub mod sshsig;
mod stage;
pub mod trial;
pub mod updater;
pub mod verify;
pub mod version;

use std::sync::{Arc, OnceLock};

use bma_capability::{BoxFuture, Capability, Ctx, Json, Refusal};
use bma_proto::messages::UpdateCheckResult;
use bma_types::Code;
use serde_json::Value;

pub use error::UpdateError;
pub use keep_up::Daemon;
pub use release::Release;
pub use source::Net;
pub use trial::Outcome;
pub use updater::{Config, Offer, Times, Updater};
pub use version::Version;

static UPDATER: OnceLock<Arc<Updater>> = OnceLock::new();

/// Sets this process's updater, once, before the daemon opens an enrolment. `false`: one was set.
pub fn configure(updater: Updater) -> bool {
    UPDATER.set(Arc::new(updater)).is_ok()
}

/// This process's updater.
#[must_use]
pub fn configured() -> Option<&'static Arc<Updater>> {
    UPDATER.get()
}

bma_capability::register!("bma-update", ["update.check"], |_scope| Ok(Arc::new(
    UpdateCheck
)));

/// `update.check`.
struct UpdateCheck;

impl Capability for UpdateCheck {
    fn handle<'a>(
        &'a self,
        _ctx: &'a Ctx<'a>,
        _t: &'a str,
        _body: Json,
    ) -> BoxFuture<'a, Result<Json, Refusal>> {
        Box::pin(async {
            let updater = configured().ok_or(Code::HelperUnsupported)?;
            let available = updater.asked().await.map_err(|why| why.code())?;
            let answer = serde_json::to_value(UpdateCheckResult {
                current: updater.current().to_string(),
                available: available.map(|version| version.to_string()),
            });
            match answer {
                Ok(Value::Object(answer)) => Ok(answer),
                _ => Err(Refusal::from(Code::HelperUnsupported)),
            }
        })
    }
}
