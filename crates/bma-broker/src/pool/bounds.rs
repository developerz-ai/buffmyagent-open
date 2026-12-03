//! [`Bounds`]: every pool has a maximum per key, an acquire wait, an idle timeout, a maximum
//! life, a process ceiling with a per-org cap of one tenth, and a bound on waiters. The numbers
//! are configuration; these are the defaults of plan 104 slice 19.

use std::time::Duration;

/// Where the pool runs: the ceilings differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Site {
    /// The cloud sidecar.
    Sidecar,
    /// The desktop helper.
    Helper,
}

/// A pool's limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// Entries one key may hold, in use or idle.
    pub max_per_key: usize,
    /// How long an acquire waits for room before it is refused.
    pub acquire_wait: Duration,
    /// An idle entry older than this is closed.
    pub idle: Duration,
    /// An entry older than this is closed on release; `None` never.
    pub max_life: Option<Duration>,
    /// Entries in the whole process.
    pub ceiling: usize,
    /// Entries of one org: one tenth of the ceiling by default.
    pub org_cap: usize,
    /// Callers one key may have waiting at once. Past it an acquire is refused at once: never an
    /// unbounded queue.
    pub max_waiting: usize,
}

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);

impl Bounds {
    /// Bounds with `ceiling` and the per-org cap at one tenth of it (at least one).
    #[must_use]
    pub const fn new(
        max_per_key: usize,
        acquire_wait: Duration,
        idle: Duration,
        max_life: Option<Duration>,
        ceiling: usize,
    ) -> Self {
        let tenth = ceiling / 10;
        Self {
            max_per_key,
            acquire_wait,
            idle,
            max_life,
            ceiling,
            org_cap: if tenth == 0 { 1 } else { tenth },
            max_waiting: 64,
        }
    }

    /// Outbound HTTP connections: 8 per key, 5 s, 60 s idle, 10 min life; 2000 on the sidecar,
    /// 200 on the helper.
    #[must_use]
    pub const fn http(site: Site) -> Self {
        let ceiling = match site {
            Site::Sidecar => 2000,
            Site::Helper => 200,
        };
        Self::new(
            8,
            SECOND.saturating_mul(5),
            MINUTE,
            Some(MINUTE.saturating_mul(10)),
            ceiling,
        )
    }

    /// SQL sessions: 4 per key, 5 s, 5 min idle, 30 min life; 200 on the sidecar, 32 on the
    /// helper.
    #[must_use]
    pub const fn sql(site: Site) -> Self {
        let ceiling = match site {
            Site::Sidecar => 200,
            Site::Helper => 32,
        };
        Self::new(
            4,
            SECOND.saturating_mul(5),
            MINUTE.saturating_mul(5),
            Some(MINUTE.saturating_mul(30)),
            ceiling,
        )
    }

    /// Upstream MCP sessions: 2 per key, 5 s, 10 min idle, 60 min life; 500 on the sidecar, 64 on
    /// the helper.
    #[must_use]
    pub const fn mcp(site: Site) -> Self {
        let ceiling = match site {
            Site::Sidecar => 500,
            Site::Helper => 64,
        };
        Self::new(
            2,
            SECOND.saturating_mul(5),
            MINUTE.saturating_mul(10),
            Some(MINUTE.saturating_mul(60)),
            ceiling,
        )
    }

    /// Local stdio servers on the helper (`105/09`): one process per key, 30 s to start, 10 min
    /// idle, no maximum life.
    #[must_use]
    pub const fn stdio() -> Self {
        Self::new(
            1,
            SECOND.saturating_mul(30),
            MINUTE.saturating_mul(10),
            None,
            64,
        )
    }

    /// The same bounds with another acquire wait.
    #[must_use]
    pub const fn with_acquire_wait(mut self, wait: Duration) -> Self {
        self.acquire_wait = wait;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_org_cap_is_a_tenth_of_the_ceiling() {
        assert_eq!(Bounds::http(Site::Sidecar).org_cap, 200);
        assert_eq!(Bounds::sql(Site::Helper).org_cap, 3);
        assert_eq!(Bounds::new(1, SECOND, SECOND, None, 5).org_cap, 1);
        assert_eq!(Bounds::mcp(Site::Sidecar).ceiling, 500);
    }
}
