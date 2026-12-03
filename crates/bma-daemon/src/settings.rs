//! What the binary hands the daemon's commands beyond `bma_cli::Env`: the directories searched for
//! `op` and `bws` (from `PATH`, read in `bins/helper`), and, in a debug build only, a test's
//! network settings ([`crate::Net::for_tests`]). Installed once, before any command runs; a
//! command reads [`options`]. Without an install it is the production default.

use std::sync::OnceLock;

use crate::enrolment::Options;

static OPTIONS: OnceLock<Options> = OnceLock::new();

/// Installs the options. `false` when they were already installed (the first one stays).
pub fn install(options: Options) -> bool {
    OPTIONS.set(options).is_ok()
}

/// The installed options, or the production default.
#[must_use]
pub fn options() -> Options {
    OPTIONS.get().cloned().unwrap_or_default()
}
