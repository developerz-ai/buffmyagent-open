//! The result handle store on the helper. A stub until slice `105/10` fills it: it registers
//! `handle.read`, `handle.stat`, `handle.search`, `handle.drop` with the daemon and answers `X_HELPER_UNSUPPORTED`.

bma_capability::unsupported!(
    "bma-handles",
    ["handle.read", "handle.stat", "handle.search", "handle.drop"]
);
