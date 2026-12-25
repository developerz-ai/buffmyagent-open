//! The executor's pools (slice 19): outbound HTTP connections, SQL sessions, upstream MCP
//! sessions, and the stdio server key of `105/09` as a type only. Each is a
//! `bma_broker::pool::Pool` keyed by security scope; [`Pools::drain`] closes a scope's entries,
//! [`Pools::cancel`] stops one actor's or grant's work.
//!
//! | Pool | Key | Per key | Wait | Idle | Life |
//! |---|---|---|---|---|---|
//! | HTTP | org, connection, secret version, proxy or none, pin | 8 | 5 s | 60 s | 10 min |
//! | SQL | org, connection, role, secret version (and dialect, read only, place, pin) | 4 | 5 s | 5 min | 30 min |
//! | MCP session | org, project, connection, secret version, proxy or none, server and plain values | 2 | 5 s | 10 min | 60 min |
//!
//! Every number is [`PoolsConfig`], with these defaults.

use std::sync::Arc;
use std::time::Duration;

use bma_broker::pool::{
    BreakerConfig, Breakers, DrainScope, HttpPool, Monotonic, Pool, Site, Snapshot, SystemMonotonic,
};
use bma_broker::{Fetched, Refusal};
use bma_types::{Code, ConnectionId};
use tokio::time::Instant;

pub use bma_broker::pool::Bounds;

use crate::batch_record::{BatchRecords, RecordLimits};
use crate::lanes::{Fair, Lanes};
use crate::mcp_session::{McpKey, McpSession};
use crate::sql::pool::{SqlConn, SqlKey};
use crate::work::{Cancel, Works};

/// Running requests per (org, connection), shared by single calls, steps and bulk.
pub const LANE_WIDTH: usize = 5;
/// How long a drain waits for calls in flight before it stops them.
pub const HARD_STOP: Duration = Duration::from_secs(5);

/// The numbers of an executor's pools.
#[derive(Clone)]
pub struct PoolsConfig {
    /// Outbound HTTP connections.
    pub http: Bounds,
    /// SQL sessions.
    pub sql: Bounds,
    /// Upstream MCP sessions.
    pub mcp: Bounds,
    /// Running requests per (org, connection).
    pub lane_width: usize,
    /// Batch workers, shared round robin by org.
    pub batch_workers: usize,
    /// Batch steps one org may have waiting for a worker.
    pub batch_queue: usize,
    /// Batch workers one org may hold at once: a tenth of them, at least a lane's width.
    pub batch_org_cap: usize,
    /// The batch record's bounds.
    pub batch_records: RecordLimits,
    /// How long a drain waits before it stops what still runs.
    pub hard_stop: Duration,
    /// The breakers' numbers.
    pub breaker: BreakerConfig,
    /// The breakers' clock.
    pub clock: Arc<dyn Monotonic>,
}

impl PoolsConfig {
    /// The defaults of `site`.
    #[must_use]
    pub fn new(site: Site) -> Self {
        Self {
            http: Bounds::http(site),
            sql: Bounds::sql(site),
            mcp: Bounds::mcp(site),
            lane_width: LANE_WIDTH,
            batch_workers: match site {
                Site::Sidecar => 64,
                Site::Helper => 8,
            },
            batch_queue: 256,
            batch_org_cap: match site {
                Site::Sidecar => 64 / 10,
                Site::Helper => 8,
            }
            .max(LANE_WIDTH),
            batch_records: RecordLimits::default(),
            hard_stop: HARD_STOP,
            breaker: BreakerConfig::default(),
            clock: Arc::new(SystemMonotonic::default()),
        }
    }
}

/// The pools' site of a broker profile.
pub(crate) fn site_of(profile: &bma_broker::Profile) -> Site {
    match profile {
        bma_broker::Profile::Cloud { .. } => Site::Sidecar,
        // The extension has no pools (the browser owns its connections); a native executor
        // built with its profile, for tests, sizes them as a helper.
        bma_broker::Profile::Helper { .. } | bma_broker::Profile::Extension => Site::Helper,
    }
}

/// `105/09`'s local stdio server, keyed by connection and pinned version: one process per key,
/// 30 s to start, 10 min idle ([`Bounds::stdio`]). A type only until that slice runs servers.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StdioKey {
    /// The connection.
    pub connection: ConnectionId,
    /// The pinned package version.
    pub pinned_version: String,
}

/// What a drain did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrainReport {
    /// Entries still in use when the drain started: closed on release.
    pub in_use: usize,
    /// Calls still running at the hard stop, stopped with `X_BROKER_DRAINING`.
    pub stopped: usize,
}

/// Each pool's numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolsSnapshot {
    /// Outbound HTTP.
    pub http: Snapshot,
    /// SQL.
    pub sql: Snapshot,
    /// Upstream MCP sessions.
    pub mcp: Snapshot,
    /// Times a breaker opened.
    pub breakers_opened: u64,
}

/// The pools of one executor.
pub struct Pools {
    /// Outbound HTTP connections.
    pub http: HttpPool,
    /// SQL sessions.
    pub sql: Pool<SqlKey, SqlConn>,
    /// Upstream MCP sessions.
    pub mcp: Pool<McpKey, McpSession>,
    /// Breakers per (org, connection).
    pub breakers: Breakers,
    /// Running requests per (org, connection).
    pub lanes: Lanes,
    /// Batch workers.
    pub fair: Fair,
    /// Work in flight, a test call's included (`Executor::with_keyring`).
    pub works: Arc<Works>,
    /// Batches run, for their idempotency and `resume`.
    pub batches: BatchRecords,
    hard_stop: Duration,
    acquire_wait: Duration,
}

impl Pools {
    /// Empty pools with `config`.
    #[must_use]
    pub fn new(config: PoolsConfig) -> Self {
        Self {
            http: HttpPool::new(config.http),
            sql: Pool::new(config.sql),
            mcp: Pool::new(config.mcp),
            breakers: Breakers::new(config.clock.clone(), config.breaker),
            lanes: Lanes::new(config.lane_width),
            fair: Fair::new(
                config.batch_workers,
                config.batch_queue,
                config.batch_org_cap,
            ),
            works: Arc::new(Works::default()),
            batches: BatchRecords::new(config.batch_records),
            hard_stop: config.hard_stop,
            acquire_wait: config.http.acquire_wait,
        }
    }

    /// How long a call waits for a lane.
    #[must_use]
    pub fn acquire_wait(&self) -> Duration {
        self.acquire_wait
    }

    /// `drain(scope)`, on `secret.evict`, a version change, a helper revoke and the kill switch:
    /// idle entries close at once, in-use ones on release, and calls in scope still running
    /// after the hard stop (5 s) are stopped, whether or not they hold a pooled entry. Only what
    /// started before the drain is waited for or stopped: a call that starts after it (with the
    /// item's new value) runs on (review round 2, R2-9).
    pub async fn drain(&self, scope: &DrainScope) -> DrainReport {
        let works = self.works.mark();
        let drained = [
            self.http.drain(scope),
            self.sql.drain(scope),
            self.mcp.drain(scope),
        ];
        let until = Instant::now() + self.hard_stop;
        let waiting = || {
            let [http, sql, mcp] = drained;
            self.http.in_use(scope, http.mark)
                + self.sql.in_use(scope, sql.mark)
                + self.mcp.in_use(scope, mcp.mark)
                + self.works.running_before(scope, works)
        };
        loop {
            // The waits are taken before the count is read: a release or a call leaving between
            // the two wakes this loop instead of being lost until the hard stop.
            let (http, sql, mcp, left) = (
                self.http.changed(until),
                self.sql.changed(until),
                self.mcp.changed(until),
                self.works.changed(until),
            );
            if waiting() == 0 || Instant::now() >= until {
                break;
            }
            tokio::select! {
                () = http => {}
                () = sql => {}
                () = mcp => {}
                _ = left => {}
            }
        }
        let stopped = self.works.stop(scope, works);
        let in_use = drained.iter().map(|drained| drained.in_use).sum();
        DrainReport { in_use, stopped }
    }

    /// `cancel { actor | grant }`: stops that actor's or grant's queued and running calls, and
    /// nothing else. Answers how many.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_INVALID` for a cancel without exactly one of the two.
    pub fn cancel(&self, cancel: &Cancel) -> Result<usize, Refusal> {
        cancel.check()?;
        Ok(self.works.cancel(cancel))
    }

    /// Each pool's numbers.
    #[must_use]
    pub fn snapshot(&self) -> PoolsSnapshot {
        PoolsSnapshot {
            http: self.http.snapshot(),
            sql: self.sql.snapshot(),
            mcp: self.mcp.snapshot(),
            breakers_opened: self.breakers.opened_total(),
        }
    }
}

/// A full pool or lane: `code` (`X_HOST_TIMEOUT`, `X_SQL_TIMEOUT`) with `meta.pool` and the
/// retry time.
#[must_use]
pub fn full(code: Code, retry_after: Duration) -> Refusal {
    Refusal::from(code)
        .with_meta("pool", "true")
        .with_meta("retry_after_ms", retry_after.as_millis().to_string())
}

/// An open breaker: `code` with `meta.breaker` and the retry time.
#[must_use]
pub fn breaker_open(code: Code, retry_after: Duration) -> Refusal {
    Refusal::from(code)
        .with_meta("breaker", "true")
        .with_meta("retry_after_ms", retry_after.as_millis().max(1).to_string())
}

/// What the breaker learns from a call: an answer reached the upstream (`Some(failed)`, a 5xx
/// failed) or a connect failed (`Some(true)`). A full pool, or any other refusal, tells nothing
/// (`None`): it neither closes an open breaker through its trial nor resets a closed one's
/// failures (review round 3, R3-1).
pub(crate) fn http_outcome(fetched: &Result<Fetched, Refusal>) -> Option<bool> {
    match fetched {
        Ok(fetched) => Some(fetched.status >= 500),
        Err(refusal) if refusal.meta.iter().any(|(name, _)| *name == "pool") => None,
        Err(refusal) => matches!(
            refusal.code,
            Code::HostUnreachable | Code::HostTls | Code::HostTimeout
        )
        .then_some(true),
    }
}
