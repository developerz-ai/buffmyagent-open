//! Whether a call wrote a request upstream. The executor runs a call inside [`watch`]; the broker
//! marks it right before it writes a request on a connection (pooled or its own, direct or
//! through a proxy). A call refused while nothing was marked never reached an upstream, so its
//! id may be released and the call sent again; a marked one never is.

use std::cell::Cell;

tokio::task_local! {
    static SENT: Cell<bool>;
}

/// Runs `call`, answering its output and whether it wrote a request upstream.
pub async fn watch<F: Future>(call: F) -> (F::Output, bool) {
    SENT.scope(Cell::new(false), async {
        let output = call.await;
        (output, SENT.with(Cell::get))
    })
    .await
}

/// Marks the watched call as having written a request: the broker before each request it
/// writes, the executor before a SQL statement. Outside [`watch`], nothing.
pub fn mark() {
    let _ = SENT.try_with(|sent| sent.set(true));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_call_is_unsent_until_it_marks_and_marking_outside_does_nothing() {
        mark();
        let ((), sent) = watch(async {}).await;
        assert!(!sent);
        let ((), sent) = watch(async { mark() }).await;
        assert!(sent);
        let ((), outer) = watch(async {
            let ((), inner) = watch(async { mark() }).await;
            assert!(inner);
        })
        .await;
        assert!(!outer, "a nested call's write is its own");
    }
}
