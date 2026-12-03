//! The registry: every capability linked into the binary, found with `inventory`.

use std::sync::Arc;

use bma_types::Code;

use crate::{BoxFuture, Capability, Ctx, Json, Refusal, Scope};

/// One capability crate, as it announces itself.
pub struct Registration {
    /// The crate's name: `doctor` and the kill answer show it.
    pub name: &'static str,
    /// The envelope types it answers. Two registrations may not share one.
    pub types: &'static [&'static str],
    /// Builds the instance of one enrolment.
    pub build: fn(&Scope) -> Result<Arc<dyn Capability>, Code>,
}

inventory::collect!(Registration);

/// Every registration linked in, sorted by name so the order is the same on every run.
#[must_use]
pub fn registered() -> Vec<&'static Registration> {
    let mut all: Vec<_> = inventory::iter::<Registration>.into_iter().collect();
    all.sort_by_key(|registration| registration.name);
    all
}

/// A capability built for one enrolment, with the registration it came from.
pub struct Built {
    /// Its name and types.
    pub registration: &'static Registration,
    /// The instance.
    pub capability: Arc<dyn Capability>,
}

/// Builds every registered capability for `scope`.
///
/// # Errors
///
/// The first build that failed, or `X_HELPER_UNSUPPORTED` when two registrations claim one type:
/// a message must have exactly one owner.
pub fn build_all(scope: &Scope) -> Result<Vec<Built>, Code> {
    let all = registered();
    let mut claimed: Vec<&str> = Vec::new();
    for registration in &all {
        for t in registration.types {
            if claimed.contains(t) {
                return Err(Code::HelperUnsupported);
            }
            claimed.push(t);
        }
    }
    all.into_iter()
        .map(|registration| {
            Ok(Built {
                registration,
                capability: (registration.build)(scope)?,
            })
        })
        .collect()
}

/// A capability that is not built yet: every message is `X_HELPER_UNSUPPORTED`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Unsupported;

impl Capability for Unsupported {
    fn handle<'a>(
        &'a self,
        _ctx: &'a Ctx<'a>,
        _t: &'a str,
        _body: Json,
    ) -> BoxFuture<'a, Result<Json, Refusal>> {
        Box::pin(async { Err(Refusal::from(Code::HelperUnsupported)) })
    }
}

/// Registers a capability: its crate name, its envelope types and how to build it for a scope.
#[macro_export]
macro_rules! register {
    ($name:literal, [$($t:literal),* $(,)?], $build:expr) => {
        $crate::inventory::submit! {
            $crate::Registration { name: $name, types: &[$($t),*], build: $build }
        }

        /// Names this crate in the binary, so the linker keeps its registration.
        pub const CAPABILITY: &str = $name;
    };
}

/// Registers a capability whose slice has not landed: its types answer `X_HELPER_UNSUPPORTED`.
#[macro_export]
macro_rules! unsupported {
    ($name:literal, [$($t:literal),* $(,)?]) => {
        $crate::register!($name, [$($t),*], |_scope| {
            Ok(::std::sync::Arc::new($crate::Unsupported))
        });
    };
}
