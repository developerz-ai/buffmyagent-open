//! Counts and durations by route, connection kind and code, as Prometheus text. Every label value
//! is a `&'static str` from a fixed set (route names, `Kind`, `Code`), so no label carries
//! user-supplied cardinality: no org, project, host or id.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::Duration;

/// One series: `(route, kind, code)`.
type Labels = (&'static str, &'static str, &'static str);

/// The label value of a call that ended without a code.
pub const OK: &str = "ok";
/// The kind label of a route that is not about one connection.
pub const NO_KIND: &str = "none";

/// The process's counters.
#[derive(Debug, Default)]
pub struct Metrics {
    series: Mutex<BTreeMap<Labels, (u64, Duration)>>,
}

impl Metrics {
    /// Counts one answer and its duration.
    pub fn observe(
        &self,
        route: &'static str,
        kind: &'static str,
        code: &'static str,
        took: Duration,
    ) {
        if let Ok(mut series) = self.series.lock() {
            let entry = series.entry((route, kind, code)).or_default();
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.saturating_add(took);
        }
    }

    /// The text exposition format, version 0.0.4.
    #[must_use]
    pub fn render(&self, draining: bool) -> String {
        let series = self
            .series
            .lock()
            .map(|series| series.clone())
            .unwrap_or_default();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# HELP bma_sidecar_requests_total Answers, by route, connection kind and code.\n\
             # TYPE bma_sidecar_requests_total counter"
        );
        for ((route, kind, code), (count, _)) in &series {
            let _ = writeln!(
                out,
                "bma_sidecar_requests_total{{route=\"{route}\",kind=\"{kind}\",code=\"{code}\"}} {count}"
            );
        }
        let _ = writeln!(
            out,
            "# HELP bma_sidecar_request_duration_seconds Time to answer.\n\
             # TYPE bma_sidecar_request_duration_seconds summary"
        );
        for ((route, kind, code), (count, took)) in &series {
            let labels = format!("route=\"{route}\",kind=\"{kind}\",code=\"{code}\"");
            let _ = writeln!(
                out,
                "bma_sidecar_request_duration_seconds_sum{{{labels}}} {}\n\
                 bma_sidecar_request_duration_seconds_count{{{labels}}} {count}",
                took.as_secs_f64()
            );
        }
        let _ = writeln!(
            out,
            "# HELP bma_sidecar_draining 1 while the process drains for shutdown.\n\
             # TYPE bma_sidecar_draining gauge\nbma_sidecar_draining {}",
            u8::from(draining)
        );
        out
    }
}
