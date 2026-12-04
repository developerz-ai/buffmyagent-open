//! The named counters of a `kill` answer, read by the app (`kill.result`). Each is the `stopped`
//! count of the rows whose registration name maps to it; survivors stay in the rows and the
//! answer's `survivors`. A counter whose capability is not built yet is 0.
//!
//! | Counter | Row |
//! |---|---|
//! | `runs_stopped` | `bma-proc` |
//! | `exec_cancelled` | `requests`, the daemon's own row for cancelled in-flight requests |
//! | `stdio_stopped` | `bma-mcphost` |
//! | `watches_stopped` | none yet (`104/21`) |
//! | `pools_drained` | none yet (`104/19`) |
//! | `handles_dropped` | `bma-handles` |

use bma_capability::{Json, Stopped};
use serde_json::Value;

/// Every counter name, in the order above.
pub const COUNTERS: [&str; 6] = [
    "runs_stopped",
    "exec_cancelled",
    "stdio_stopped",
    "watches_stopped",
    "pools_drained",
    "handles_dropped",
];

fn counter_of(row: &str) -> Option<&'static str> {
    match row {
        "bma-proc" => Some("runs_stopped"),
        "requests" => Some("exec_cancelled"),
        "bma-mcphost" => Some("stdio_stopped"),
        "bma-handles" => Some("handles_dropped"),
        _ => None,
    }
}

/// Writes the six counters into `answer`, summed over `rows`.
pub fn insert<'a>(answer: &mut Json, rows: impl IntoIterator<Item = &'a (&'static str, Stopped)>) {
    let mut totals = [0u64; COUNTERS.len()];
    for (name, stopped) in rows {
        let Some(counter) = counter_of(name) else {
            continue;
        };
        if let Some(at) = COUNTERS.iter().position(|c| *c == counter) {
            totals[at] = totals[at].saturating_add(u64::from(stopped.stopped));
        }
    }
    for (name, total) in COUNTERS.iter().zip(totals) {
        answer.insert((*name).to_owned(), Value::from(total));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_six_names_the_app_reads_are_always_there() {
        assert_eq!(
            COUNTERS,
            [
                "runs_stopped",
                "exec_cancelled",
                "stdio_stopped",
                "watches_stopped",
                "pools_drained",
                "handles_dropped",
            ]
        );
        let one = |stopped, survivors| Stopped { stopped, survivors };
        let rows = [
            ("requests", one(2, 1)),
            ("bma-proc", one(3, 0)),
            ("bma-proc", one(1, 0)),
            ("bma-mcphost", one(4, 0)),
            ("bma-handles", one(5, 0)),
            ("bma-paths", one(9, 0)),
        ];
        let mut answer = Json::new();
        insert(&mut answer, &rows);
        let got: Vec<u64> = COUNTERS
            .iter()
            .map(|n| answer[*n].as_u64().unwrap())
            .collect();
        assert_eq!(got, [4, 2, 4, 0, 0, 5]);
        let mut empty = Json::new();
        insert(&mut empty, &[]);
        assert!(COUNTERS.iter().all(|n| empty[*n] == 0));
    }
}
