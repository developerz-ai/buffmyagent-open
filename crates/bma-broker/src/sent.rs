//! What a call did that a retry has to know ([`Trace`]): whether it wrote a request upstream,
//! whether its approval was spent, and how its last request was answered. The executor runs a call
//! inside [`watch`]; the broker marks it right before it writes a request on a connection (pooled
//! or its own, direct or through a proxy) and notes the status line it read back, and the executor
//! marks it before a SQL statement and when it spends an approval. A call refused with nothing
//! written and nothing spent may have its id released and be sent again; any other never is, and
//! its answer offers no retry.
//!
//! What stops a call belongs inside [`watch`] too: the trace then outlives the call that was
//! dropped, and says of it what was true when it stopped.

use std::cell::Cell;
use std::pin::Pin;

tokio::task_local! {
    static TRACE: Cell<Trace>;
}

/// What a watched call did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Trace {
    /// A request, or a statement, was about to be written upstream: it may have arrived. While
    /// this is `false`, nothing of the call left.
    pub wrote: bool,
    /// The call's approval was spent.
    pub spent: bool,
    /// The status that answered the last request written, once its status line was read.
    pub status: Option<u16>,
}

/// Runs `call`, answering its output and what it did. A call watched inside another one is its
/// own: the outer trace shows nothing of it. It comes boxed, because a call's future is large: held
/// here as it is, it would lie on the stack once more for each watch around it.
pub async fn watch<F: Future + ?Sized>(call: Pin<Box<F>>) -> (F::Output, Trace) {
    TRACE
        .scope(Cell::default(), async {
            let output = call.await;
            (output, TRACE.with(Cell::get))
        })
        .await
}

fn change(edit: impl FnOnce(&mut Trace)) {
    let _ = TRACE.try_with(|cell| {
        let mut trace = cell.get();
        edit(&mut trace);
        cell.set(trace);
    });
}

/// Marks the watched call as writing a request (the broker before each request, the executor
/// before a SQL statement). It has no answer yet, whatever answered the one before it. Outside
/// [`watch`], nothing.
pub fn mark() {
    change(|trace| {
        trace.wrote = true;
        trace.status = None;
    });
}

/// Notes that the last request marked was answered with `status`. Outside [`watch`], nothing.
pub(crate) fn answered(status: u16) {
    change(|trace| trace.status = Some(status));
}

/// Notes that the watched call's approval was spent. Outside [`watch`], nothing.
pub fn spend() {
    change(|trace| trace.spent = true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_call_is_unsent_until_it_marks_and_marking_outside_does_nothing() {
        mark();
        let ((), trace) = watch(Box::pin(async {})).await;
        assert_eq!(trace, Trace::default());
        let ((), trace) = watch(Box::pin(async { mark() })).await;
        assert!(trace.wrote && !trace.spent);
        let ((), outer) = watch(Box::pin(async {
            let ((), inner) = watch(Box::pin(async { mark() })).await;
            assert!(inner.wrote);
        }))
        .await;
        assert_eq!(outer, Trace::default(), "a nested call's write is its own");
    }

    #[tokio::test]
    async fn a_spent_approval_is_not_a_request_written() {
        let ((), trace) = watch(Box::pin(async { spend() })).await;
        assert!(trace.spent && !trace.wrote);
    }

    #[tokio::test]
    async fn the_status_is_the_last_requests_or_none() {
        let ((), trace) = watch(Box::pin(async {
            mark();
            answered(307);
        }))
        .await;
        assert_eq!(trace.status, Some(307));
        let ((), trace) = watch(Box::pin(async {
            mark();
            answered(307);
            mark();
        }))
        .await;
        assert_eq!(trace.status, None, "the second request got no answer");
    }

    /// The call that is dropped by what stopped it still told what it did.
    #[tokio::test]
    async fn the_trace_outlives_a_call_that_was_dropped() {
        for writes in [true, false] {
            let call = async {
                if writes {
                    mark();
                }
                std::future::pending::<()>().await;
            };
            let ((), trace) = watch(Box::pin(async {
                tokio::select! {
                    biased;
                    () = call => {}
                    () = std::future::ready(()) => {}
                }
            }))
            .await;
            assert_eq!(trace.wrote, writes);
        }
    }
}
