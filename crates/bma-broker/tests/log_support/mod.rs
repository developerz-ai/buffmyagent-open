//! What this process logs at `TRACE`, from every crate and every thread, and the search for a
//! value in it. The field filter is the binaries' own ([`SafeFields`]); the level is lower than
//! theirs on purpose, so a line nobody sees today is not the one that leaks tomorrow.
//!
//! The subscriber is the process's: a test that sets something up with the value it looks for
//! does that before it calls [`record`].

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::sync::{Arc, LazyLock, Mutex};

use bma_broker::{Needles, SafeFields, SecretBytes};
use tracing::Level;

#[derive(Clone, Default)]
pub struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    pub fn bytes(&self) -> Vec<u8> {
        self.0.lock().unwrap().clone()
    }

    /// Fails when nothing was recorded, or when it holds one of `values` in any encoding.
    pub fn assert_free_of(&self, values: &[&[u8]]) {
        let log = self.bytes();
        assert!(!log.is_empty(), "the subscriber recorded nothing");
        let held = held_in(&log, values);
        let text = String::from_utf8_lossy(&log);
        assert!(held.is_empty(), "{held:?} reached the log:\n{text}");
    }
}

static LOG: LazyLock<Captured> = LazyLock::new(|| {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(Level::TRACE)
        .with_writer(move || writer.clone())
        .fmt_fields(SafeFields)
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("one subscriber per process");
    captured
});

/// Records every event from now on.
pub fn record() -> &'static Captured {
    &LOG
}

/// Which of `values` `said` holds, in any encoding the redactor finds.
pub fn held_in(said: &[u8], values: &[&[u8]]) -> Vec<String> {
    let held = |value: &&&[u8]| {
        let secret = SecretBytes::new(value.to_vec());
        let (needles, _) = Needles::build(&[&secret], &[]).unwrap();
        needles.scrub(said).1 > 0
    };
    let names = values.iter().filter(held);
    names
        .map(|value| String::from_utf8_lossy(value).into_owned())
        .collect()
}
