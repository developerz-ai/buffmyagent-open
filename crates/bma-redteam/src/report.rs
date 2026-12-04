//! How a case tells the runner it does not apply to a target. A Rust test has no third verdict,
//! and a case that returns early would read as a pass: so it says so in a file the runner
//! (`bin/redteam`) reads, and on stderr for a person.

use std::io::Write as _;
use std::path::Path;

use crate::target::Target;

/// Records that `attack` does not apply to `target`, and why: a file
/// `<dir>/<attack>.<target>.na` holding `why` when the runner named a directory
/// (`BMA_REDTEAM_REPORT`, read by the caller), and one line on stderr either way.
pub fn not_applicable(dir: Option<&Path>, attack: &str, target: Target, why: &str) {
    let name = target.name();
    let _ = writeln!(std::io::stderr(), "redteam: n/a {attack} on {name}: {why}");
    if let Some(dir) = dir {
        let _ = std::fs::create_dir_all(dir);
        let _ = std::fs::write(dir.join(format!("{attack}.{name}.na")), why);
    }
}
