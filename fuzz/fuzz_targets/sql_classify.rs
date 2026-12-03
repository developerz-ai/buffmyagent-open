//! Bytes as SQL, classified in both dialects and both modes (104/10, step 3).
//!
//! Asserts: no panic, and each classification of an input up to 64 KiB takes under 50 ms of
//! this thread's CPU time (CPU time, not wall time: a busy machine must not fail the target).

#![no_main]

use std::time::Duration;

use bma_broker::Mode;
use bma_exec::message::Dialect;
use bma_exec::sql::classify_for;
use libfuzzer_sys::fuzz_target;

const BUDGET: Duration = Duration::from_millis(50);

fn thread_cpu() -> Duration {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid timespec for the call to write.
    let done = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut now) };
    assert_eq!(done, 0, "clock_gettime");
    Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let text = String::from_utf8_lossy(data);
    for dialect in [Dialect::Postgres, Dialect::Mysql] {
        for mode in [Mode::Read, Mode::Write] {
            let started = thread_cpu();
            let classified = classify_for(dialect, &text, mode);
            let spent = thread_cpu() - started;
            assert!(spent < BUDGET, "{spent:?} for {} bytes", data.len());
            assert!(!classified.class.is_empty());
        }
    }
});
