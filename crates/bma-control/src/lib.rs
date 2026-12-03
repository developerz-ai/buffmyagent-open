//! Kill switch, local logs, doctor and report. A stub until slice `105/14` fills it: it registers
//! `kill` with the daemon and answers `X_HELPER_UNSUPPORTED`.

bma_capability::unsupported!("bma-control", ["kill"]);
