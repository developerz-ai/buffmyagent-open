//! What a panic ends: the process, or one piece of work.
//!
//! A release build unwinds, and the hook of [`install`] ends the process all the same. A lock
//! whose holder panicked is poisoned, and much of this code then refuses for good: a process that
//! starts again is better than one that stays up and refuses everybody. The exception is
//! [`contained`], for work on bytes somebody else wrote that holds nothing another call needs.
//!
//! | What panics | Ends |
//! |---|---|
//! | the work of [`contained`] | that work, with [`Panicked`] |
//! | a `drop` while that work unwinds | the process |
//! | anything else, on that thread afterwards or on another one meanwhile | the process |
//!
//! `tests/panic_policy.rs` holds the list of the marked places, and what their files may name.

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind, set_hook};

thread_local! {
    /// Whether the next panic on this thread may unwind. The one after it may not.
    static MAY_UNWIND: Cell<bool> = const { Cell::new(false) };
}

/// The work panicked. The log says where; what the panic said is not kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the work panicked")]
pub struct Panicked;

/// An input of [`contained`] that belongs to one piece of work alone: what it owns nobody else
/// can reach, what it borrows it only reads. No lock, no channel, no `Arc` of something that
/// changes.
pub trait Alone {}

/// Runs `work` on `input`; a panic in it ends the work and not the process.
///
/// `work` is a plain function, so it captures nothing, and `input` is moved in: when the work
/// panics, everything it had begun with is dropped, and no half-changed state is left to read.
///
/// # Errors
///
/// [`Panicked`].
pub fn contained<I: Alone, O>(input: I, work: fn(I) -> O) -> Result<O, Panicked> {
    let outer = MAY_UNWIND.replace(true);
    let done = catch_unwind(AssertUnwindSafe(|| work(input)));
    MAY_UNWIND.set(outer);
    done.map_err(|_| Panicked)
}

/// Makes every panic outside [`contained`] end the process, once `report` was given its place
/// (`file:line`). Never its message: that can quote the bytes the code was working on.
pub fn install(report: fn(&str)) {
    set_hook(Box::new(move |info| {
        let may_unwind = MAY_UNWIND
            .try_with(|may| may.replace(false))
            .unwrap_or(false);
        let place = info.location().map_or_else(
            || "an unknown place".to_owned(),
            |at| format!("{}:{}", at.file(), at.line()),
        );
        report(&place);
        if !may_unwind {
            std::process::abort();
        }
    }));
}
