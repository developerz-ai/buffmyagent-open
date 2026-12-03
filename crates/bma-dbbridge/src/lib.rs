//! Local database targets on the helper. A stub until slice `105/07` fills it: it registers
//! `db.probe` with the daemon and answers `X_HELPER_UNSUPPORTED`.

bma_capability::unsupported!("bma-dbbridge", ["db.probe"]);
