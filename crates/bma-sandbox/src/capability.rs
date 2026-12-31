//! What `hello` and `doctor` say of this machine: the modes that hold here. No message is answered.

use std::sync::Arc;

use bma_capability::{BoxFuture, Capability, Ctx, Json, Probe, Refusal, Unsupported};

struct Modes;

impl Capability for Modes {
    fn handle<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        t: &'a str,
        body: Json,
    ) -> BoxFuture<'a, Result<Json, Refusal>> {
        Unsupported.handle(ctx, t, body)
    }

    fn probe(&self) -> Probe {
        let modes = crate::modes().into_iter();
        Probe {
            sandbox: modes.map(|mode| mode.name().to_owned()).collect(),
            ..Probe::default()
        }
    }
}

bma_capability::register!("bma-sandbox", [], |_scope| Ok(Arc::new(Modes)));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_offers_the_modes_that_hold_here_by_their_names_and_no_other() {
        let offered = Modes.probe().sandbox;
        if crate::here().is_ok() {
            assert_eq!(offered, ["fs", "fs_nonet"]);
        } else {
            assert!(offered.is_empty(), "{offered:?}");
        }
        let linked = bma_capability::registered();
        assert!(linked.iter().any(|each| each.name == CAPABILITY));
    }
}
