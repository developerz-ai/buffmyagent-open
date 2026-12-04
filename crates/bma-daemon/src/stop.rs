//! `Host::stop` of an enrolment.
//!
//! Everything (`Exit`, `Kill(All)`): new requests are held off, in-flight ones cancelled and
//! waited for at most [`REQUESTS_GONE`], and the executors' value cache emptied; then every
//! capability is told at once, so one slow capability does not hold up the others' stops, while
//! the server-side cancels of dropped SQL statements are awaited until [`STATEMENTS_GONE`] after
//! the stop began and every pooled entry of the org is drained (104/19.7). Row `requests`: a
//! request still running, or a statement not confirmed gone from its server, is a survivor.
//!
//! A project or run kill cancels only the requests whose body names that project or run (and
//! waits for them, bounded the same), stops that work in the pools and drains a killed project's
//! pooled connections (104/19), then settles the server-side cancels of that project's or run's
//! SQL statements (and of any untagged one) until [`STATEMENTS_GONE`], and answers its own
//! `requests` row: a statement not confirmed gone is a survivor there too.
//!
//! An evict drops the items' cached values and drains their pooled entries (104/19.7).

use bma_capability::{KillScope, Shutdown, Stopped};

use crate::enrolment::EnrolmentCtx;

/// How long a kill or a shutdown waits for cancelled requests to let go (their own grace is
/// [`crate::dispatch::CANCEL_GRACE`]).
pub const REQUESTS_GONE: std::time::Duration = std::time::Duration::from_secs(2);
/// How long after a stop began it waits for the server-side cancels of SQL statements whose
/// calls it dropped. Inside the kill's 5 s bound.
pub const STATEMENTS_GONE: std::time::Duration = std::time::Duration::from_millis(4500);

/// Stops what `reason` names on `ctx`; the rows by capability.
pub async fn stop(ctx: &EnrolmentCtx, reason: &Shutdown) -> Vec<(&'static str, Stopped)> {
    let began = tokio::time::Instant::now();
    let _hold = matches!(reason, Shutdown::Exit | Shutdown::Kill(_)).then(|| ctx.flight.hold());
    let everything = matches!(
        reason,
        Shutdown::Exit | Shutdown::Kill(bma_capability::KillScope::All)
    );
    let mut cancelled = 0;
    if everything {
        cancelled = ctx.flight.cancel_all();
        ctx.transfers.clear();
        ctx.executors.evict_all();
        tracing::debug!(target: "bma.stop", cancelled, "stop: requests cancelled");
        let _ = tokio::time::timeout(REQUESTS_GONE, ctx.flight.idle()).await;
        tracing::debug!(target: "bma.stop", left = ctx.flight.count(), ms = ms_since(began), "stop: requests waited");
    } else if let Shutdown::Kill(scope) = reason {
        // A project or run kill cancels the requests naming it and waits for them, bounded.
        cancelled = ctx.flight.cancel_scope(scope);
        let _ = tokio::time::timeout(REQUESTS_GONE, ctx.flight.idle_scope(scope)).await;
        // Then the pools' own record of that work stops too, and a project's pooled connections
        // are drained (104/19): the requests are gone, so the drain does not wait on them.
        if let Some(scope) = work_scope(reason) {
            ctx.executors.kill(ctx.org, &scope).await;
        }
    } else if let Shutdown::Evict(items) = reason {
        // A revoked or rotated item: its pooled connections and sessions go, and a call still
        // running with it is stopped after the pools' hard stop (104/19.7).
        ctx.executors.evict(items);
        if !items.is_empty() {
            ctx.executors.drain(&drain_scope(ctx, items.clone())).await;
        }
    }
    let requests = async {
        if let Shutdown::Kill(scope @ (KillScope::Project(_) | KillScope::Runs(_))) = reason {
            // A dropped SQL call frees its slot at once: its server-side cancel, settled for this
            // scope, says whether the statement is gone.
            let bound =
                (began + STATEMENTS_GONE).saturating_duration_since(tokio::time::Instant::now());
            let unconfirmed = ctx.executors.settle_scope(bound, scope).await;
            let left = ctx.flight.count_scope(scope).saturating_add(unconfirmed);
            let cancelled = u32::try_from(cancelled.max(left)).unwrap_or(u32::MAX);
            let left = u32::try_from(left).unwrap_or(u32::MAX);
            let stopped = cancelled.saturating_sub(left);
            return Some((
                "requests",
                Stopped {
                    stopped,
                    survivors: left,
                },
            ));
        }
        if !everything {
            return None;
        }
        let bound =
            (began + STATEMENTS_GONE).saturating_duration_since(tokio::time::Instant::now());
        // The kill switch: every pooled entry of this org goes too (104/19.7). The requests were
        // cancelled above, so nothing holds an entry and the drain does not wait.
        let org = drain_scope(ctx, Vec::new());
        let drained = ctx.executors.drain(&org);
        let (unconfirmed, _) =
            futures_util::future::join(ctx.executors.settle(bound), drained).await;
        tracing::debug!(target: "bma.stop", unconfirmed, ms = ms_since(began), "stop: statements settled");
        let left = ctx.flight.count().saturating_add(unconfirmed);
        let cancelled = u32::try_from(cancelled).unwrap_or(u32::MAX);
        let left = u32::try_from(left).unwrap_or(u32::MAX);
        Some((
            "requests",
            Stopped {
                stopped: cancelled.saturating_sub(left),
                survivors: left,
            },
        ))
    };
    let stops = ctx.capabilities().iter().map(|built| async move {
        let stopped = built.capability.shutdown(reason).await;
        tracing::debug!(target: "bma.stop", name = built.registration.name, ms = ms_since(began), "stop: capability stopped");
        (built.registration.name, stopped)
    });
    let (requests, stops) =
        futures_util::future::join(requests, futures_util::future::join_all(stops)).await;
    requests.into_iter().chain(stops).collect()
}

/// `ctx`'s org's pooled entries, narrowed to `items` when there are any.
fn drain_scope(ctx: &EnrolmentCtx, items: Vec<bma_types::ItemId>) -> bma_broker::pool::DrainScope {
    bma_broker::pool::DrainScope {
        org: Some(ctx.org),
        connection: None,
        items,
    }
}

/// The pools' scope of a project or runs kill.
fn work_scope(reason: &Shutdown) -> Option<bma_exec::work::KillScope> {
    match reason {
        Shutdown::Kill(bma_capability::KillScope::Project(project)) => {
            Some(bma_exec::work::KillScope::Project(project.clone()))
        }
        Shutdown::Kill(bma_capability::KillScope::Runs(runs)) => {
            Some(bma_exec::work::KillScope::Runs(runs.clone()))
        }
        _ => None,
    }
}

fn ms_since(began: tokio::time::Instant) -> u64 {
    u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX)
}
