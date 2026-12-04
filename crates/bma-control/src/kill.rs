//! The kill switch: `kill` from the cloud, `buffmyagent stop-all` at the machine, the companion.
//!
//! | Step | Who |
//! |---|---|
//! | 1. store the pause, when the order carries one: later requests answer `X_HELPER_PAUSED` | [`Host::set_paused`] |
//! | 2. refuse new work, cancel in-flight requests, then every capability at once: runs (`stop_tree`), stdio servers, watches, pools, caches, handles of the scope | [`Host::stop`] with [`Shutdown::Kill`] |
//! | 3. bound it: past [`KILL_BOUND`] the answer says `timed_out` and is not done | here |
//! | 4. one local log line: scope word, counts, duration, who; never the reason | here |
//! | 5. answer with counts per capability, survivors included, and the app's named counters | here, [`crate::counters`] |
//!
//! The answer is done only when no capability reports a survivor and nothing timed out: a kill
//! never reports done over a survivor. A `runs` order is answered per item, `ok` or `failed`
//! with `X_HELPER_TIMEOUT`; a run this helper does not hold (ended, or another org's) answers
//! `ok` with nothing stopped, the same shape as one that had just ended.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bma_broker::Refusal;
use bma_capability::{BoxFuture, Capability, Ctx, Host, Json, KillScope, Scope, Shutdown, Stopped};
use bma_types::Code;
use serde_json::{Value, json};

use crate::order::{Order, Target};

/// The longest a kill takes before it answers.
pub const KILL_BOUND: Duration = Duration::from_secs(5);

/// The `kill` capability of one enrolment.
#[derive(Clone, Copy, Debug)]
pub struct Kill {
    bound: Duration,
}

impl Default for Kill {
    fn default() -> Self {
        Self { bound: KILL_BOUND }
    }
}

impl Kill {
    /// Carries out `order` on `host`, for enrolment `org` (its slug, for the log line).
    pub async fn run(&self, host: &dyn Host, org: &str, order: &Order) -> Json {
        let started = Instant::now();
        let until = tokio::time::Instant::now() + self.bound;
        tracing::debug!(target: "bma.stop", "kill: start");
        // In memory before the stop starts; the file is written alongside, in the same bound.
        let pausing = order
            .pause
            .as_ref()
            .map(|id| host.pause_now(Some(id.clone())));
        let pause = async {
            let pausing = pausing?;
            let stored = tokio::time::timeout_at(until, pausing).await;
            tracing::debug!(target: "bma.stop", ms = ms_since(started), "kill: pause stored");
            Some(matches!(stored, Ok(Ok(()))))
        };
        let stop = async {
            match &order.target {
                Target::Scope(scope) => self.one(host, scope.clone()).await,
                Target::Runs(runs) => self.items(host, runs).await,
            }
        };
        let (pause_stored, mut answer) = futures_util::future::join(pause, stop).await;
        let ms = ms_since(started);
        tracing::debug!(target: "bma.stop", ms, "kill: stop returned");
        let count = |name: &str| answer.get(name).and_then(Value::as_u64).unwrap_or(0);
        let (stopped, survivors) = (count("stopped"), count("survivors"));
        let done = answer.get("done") == Some(&Value::Bool(true)) && pause_stored != Some(false);
        tracing::warn!(
            target: "bma.kill",
            org = %org,
            scope = order.scope_word(),
            by = order.by.as_deref().unwrap_or("-"),
            pause = order.pause.as_deref().unwrap_or("-"),
            stopped,
            survivors,
            done,
            ms,
            "kill"
        );
        answer.insert("done".into(), Value::Bool(done));
        answer.insert("ms".into(), Value::from(ms));
        answer.insert("scope".into(), Value::from(order.scope_word()));
        answer.insert(
            "paused".into(),
            order.pause.clone().map_or(Value::Null, Value::from),
        );
        if pause_stored == Some(false) {
            answer.insert("pause_code".into(), Value::from(Code::HelperBusy.as_str()));
        }
        answer
    }

    /// One `Host::stop`, bounded; the rows by capability.
    async fn bounded_stop(
        &self,
        host: &dyn Host,
        scope: KillScope,
    ) -> Option<Vec<(&'static str, Stopped)>> {
        let reason = Shutdown::Kill(scope);
        tokio::time::timeout(self.bound, host.stop(&reason))
            .await
            .ok()
    }

    async fn one(&self, host: &dyn Host, scope: KillScope) -> Json {
        let rows = self.bounded_stop(host, scope).await;
        let mut answer = Json::new();
        let (total, timed_out) = match &rows {
            Some(rows) => (sum(rows.iter().map(|(_, s)| *s)), false),
            None => (Stopped::default(), true),
        };
        let rows = rows.unwrap_or_default();
        crate::counters::insert(&mut answer, &rows);
        let capabilities: Vec<Value> = rows
            .into_iter()
            .map(
                |(name, s)| json!({ "name": name, "stopped": s.stopped, "survivors": s.survivors }),
            )
            .collect();
        answer.insert("stopped".into(), Value::from(total.stopped));
        answer.insert("survivors".into(), Value::from(total.survivors));
        answer.insert("timed_out".into(), Value::Bool(timed_out));
        answer.insert(
            "done".into(),
            Value::Bool(!timed_out && total.survivors == 0),
        );
        answer.insert("capabilities".into(), Value::Array(capabilities));
        answer
    }

    async fn items(&self, host: &dyn Host, runs: &[String]) -> Json {
        let stops = runs
            .iter()
            .map(|run| self.bounded_stop(host, KillScope::Runs(vec![run.clone()])));
        let rows = futures_util::future::join_all(stops).await;
        let mut total = Stopped::default();
        let mut done = true;
        let all: Vec<(&'static str, Stopped)> = rows.iter().flatten().flatten().copied().collect();
        let items: Vec<Value> = runs
            .iter()
            .zip(rows)
            .map(|(run, rows)| {
                let one = rows.as_ref().map(|rows| sum(rows.iter().map(|(_, s)| *s)));
                let failed = one.is_none_or(|s| s.survivors > 0);
                let one = one.unwrap_or(Stopped {
                    stopped: 0,
                    survivors: 0,
                });
                total = sum([total, one]);
                done &= !failed;
                let mut item = json!({
                    "run": run,
                    "status": if failed { "failed" } else { "ok" },
                    "stopped": one.stopped,
                    "survivors": one.survivors,
                });
                if failed {
                    item["code"] = Value::from(Code::HelperTimeout.as_str());
                    item["timed_out"] = Value::Bool(rows.is_none());
                }
                item
            })
            .collect();
        let mut answer = Json::new();
        crate::counters::insert(&mut answer, &all);
        answer.insert("stopped".into(), Value::from(total.stopped));
        answer.insert("survivors".into(), Value::from(total.survivors));
        answer.insert(
            "timed_out".into(),
            Value::Bool(items.iter().any(|i| i["timed_out"] == true)),
        );
        answer.insert("done".into(), Value::Bool(done));
        answer.insert("items".into(), Value::Array(items));
        answer
    }
}

fn ms_since(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn sum(all: impl IntoIterator<Item = Stopped>) -> Stopped {
    all.into_iter()
        .fold(Stopped::default(), |acc, one| Stopped {
            stopped: acc.stopped.saturating_add(one.stopped),
            survivors: acc.survivors.saturating_add(one.survivors),
        })
}

/// The capability as the registry builds it: it holds nothing of its own, it orders the host.
pub struct KillCapability {
    kill: Kill,
}

impl KillCapability {
    /// The capability with the default bound.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            kill: Kill::default(),
        })
    }
}

impl Capability for KillCapability {
    fn handle<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        t: &'a str,
        body: Json,
    ) -> BoxFuture<'a, Result<Json, Refusal>> {
        Box::pin(async move {
            if t != "kill" {
                return Err(Refusal::from(Code::HelperUnsupported));
            }
            let order = Order::parse(body)?;
            let host = scope_host(ctx.scope)?;
            Ok(self
                .kill
                .run(host.as_ref(), &ctx.scope.org_slug, &order)
                .await)
        })
    }
}

fn scope_host(scope: &Scope) -> Result<Arc<dyn Host>, Refusal> {
    scope.host().map_err(Refusal::from)
}
