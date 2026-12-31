//! The checks `buffmyagent doctor` adds for `105/14`, one line and one fix each. Slice `105/06`'s
//! command prints the keystore, daemon, files, tunnel, token error, clock skew and local marks;
//! these follow, per enrolment:
//!
//! | Check | From | Fix when |
//! |---|---|---|
//! | pause | the daemon's `doctor` row (`paused`), else the `paused` file | paused |
//! | sandbox modes | the merged capability probe (`probe.sandbox`) | no mode holds here |
//! | stdio runners, vendor adapters, databases | the probe | never: a list, possibly empty |
//! | update state | not built (`105/16`) | never |
//! | disk: logs | the logs directory, measured here | over the rotation's cap (rotation is broken) |
//! | disk: handles | the probe's `handles_bytes`, else the `handles` directory | never: a count |
//!
//! Sizes are read with `symlink_metadata`: a link is counted as itself, never followed.

use std::path::Path;

use serde_json::Value;

use crate::log_file::{Limits, logs_dir};

/// One check: what was found and, when not fine, the one thing to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// Fine as it is.
    pub ok: bool,
    /// What was found.
    pub what: String,
    /// What to do when it is not fine.
    pub fix: &'static str,
}

impl Check {
    fn new(ok: bool, what: String, fix: &'static str) -> Self {
        Self { ok, what, fix }
    }

    /// The line doctor prints: `ok    <what>` or `fix   <what>: <fix>`.
    #[must_use]
    pub fn line(&self) -> String {
        if self.ok {
            format!("ok    {}", self.what)
        } else {
            format!("fix   {}: {}", self.what, self.fix)
        }
    }
}

/// Bytes under `dir`, links counted as themselves, at most `depth` levels down.
#[must_use]
pub fn bytes_under(dir: &Path, depth: usize) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let meta = std::fs::symlink_metadata(entry.path()).ok()?;
            Some(if meta.is_dir() && depth > 0 {
                bytes_under(&entry.path(), depth - 1)
            } else {
                meta.len()
            })
        })
        .sum()
}

fn list(probe: &Value, name: &str) -> Vec<String> {
    probe[name]
        .as_array()
        .map(|all| {
            all.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn named(items: &[String]) -> String {
    if items.is_empty() {
        "none found".to_owned()
    } else {
        items.join(", ")
    }
}

/// The checks of enrolment `slug`. `row` is its row of the daemon's `doctor` answer, or `None`
/// when the daemon is not running (then only files are read).
#[must_use]
pub fn checks(state_dir: &Path, slug: &str, row: Option<&Value>) -> Vec<Check> {
    let paused = match row {
        Some(row) => row["paused"].as_str().map(str::to_owned),
        None => std::fs::read_to_string(state_dir.join(slug).join("paused"))
            .ok()
            .map(|id| id.trim().to_owned()),
    };
    let mut checks = vec![Check::new(
        paused.is_none(),
        match &paused {
            Some(id) => format!("{slug} paused by a kill ({id})"),
            None => format!("{slug} not paused"),
        },
        "run `buffmyagent resume` here once the cause is understood",
    )];
    let cap = Limits::default();
    let logs = bytes_under(&logs_dir(state_dir, Some(slug)), 0);
    checks.push(Check::new(
        logs <= cap.file_bytes.saturating_mul(cap.files as u64),
        format!("{slug} logs use {logs} bytes"),
        "remove the files under the logs directory; rotation keeps 5 files of 10 MiB",
    ));
    let Some(row) = row else {
        let handles = bytes_under(&state_dir.join(slug).join("handles"), 2);
        checks.push(Check::new(
            true,
            format!("{slug} handles use {handles} bytes"),
            "",
        ));
        return checks;
    };
    let probe = &row["probe"];
    let sandbox = list(probe, "sandbox");
    checks.push(Check::new(
        !sandbox.is_empty(),
        format!("{slug} sandbox: {}", named(&sandbox)),
        "a server that is to be kept to a mode does not start here: `buffmyagent stdio reach` says what is missing",
    ));
    for (name, what) in [
        ("mcp_runners", "stdio runners"),
        ("adapters", "vendor adapters"),
        ("runtimes", "agent runtimes"),
        ("db", "databases"),
    ] {
        checks.push(Check::new(
            true,
            format!("{slug} {what}: {}", named(&list(probe, name))),
            "",
        ));
    }
    let handles = probe["handles_bytes"].as_u64().unwrap_or(0);
    checks.push(Check::new(
        true,
        format!("{slug} handles use {handles} bytes"),
        "",
    ));
    checks
}

/// The machine-wide check of the update state: not built until `105/16`.
#[must_use]
pub fn update() -> Check {
    Check::new(
        true,
        "update checks: not built in this helper (105/16)".to_owned(),
        "",
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_pause_and_a_missing_sandbox_each_say_one_fix() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tmp/14");
        std::fs::create_dir_all(&root).unwrap();
        let dir = tempfile::tempdir_in(root).unwrap();
        std::fs::create_dir_all(dir.path().join("acme/logs")).unwrap();
        std::fs::write(dir.path().join("acme/logs/helper.log"), b"{}\n").unwrap();
        let row = json!({ "paused": "p-1", "probe": { "sandbox": [], "mcp_runners": ["node"], "handles_bytes": 7 } });
        let lines: Vec<String> = checks(dir.path(), "acme", Some(&row))
            .iter()
            .map(Check::line)
            .collect();
        assert!(lines.contains(&"fix   acme paused by a kill (p-1): run `buffmyagent resume` here once the cause is understood".to_owned()));
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("fix   acme sandbox: none found"))
        );
        assert!(lines.contains(&"ok    acme stdio runners: node".to_owned()));
        assert!(lines.contains(&"ok    acme logs use 3 bytes".to_owned()));
        assert!(lines.contains(&"ok    acme handles use 7 bytes".to_owned()));
        let offline: Vec<String> = checks(dir.path(), "acme", None)
            .iter()
            .map(Check::line)
            .collect();
        assert!(offline.contains(&"ok    acme not paused".to_owned()));
        assert!(update().ok);
    }
}
