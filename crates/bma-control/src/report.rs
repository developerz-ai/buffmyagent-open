//! `buffmyagent report`: a redacted archive built on this machine for the person to attach to a
//! support ticket themselves. Nothing is uploaded, ever.
//!
//! | Entry | From | Rule |
//! |---|---|---|
//! | `doctor.txt` | the lines `doctor` printed | each line at most 512 bytes |
//! | `logs/<slug>/helper.log[.n]` | each enrolment's log files | every line read back through [`crate::redact::line`]; a line that is not the layer's JSON is left out |
//! | `logs/daemon/helper.log[.n]` | the daemon's own log files | the same |
//!
//! Only those names are read, each opened without following a link and only when it is a
//! regular file: a log file swapped for a link to a key file is skipped and listed as skipped.
//! Keys (`keys.bin`), handle files, enrolment and trust files are never named, so never read.
//! The archive is a plain `ustar` file, mode 0600, under `<state>/reports/`.

use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use crate::log_file::{Limits, logs_dir, open_read, private_dir, rotation};
use crate::redact;
use crate::tar::Tar;

/// The directory reports are written to, under the state directory.
pub const REPORTS_DIR: &str = "reports";
/// The longest doctor line kept.
const MAX_DOCTOR_LINE: usize = 512;

/// What went into one archive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The archive.
    pub path: PathBuf,
    /// Each entry's name and how many lines it holds.
    pub entries: Vec<(String, usize)>,
    /// Lines left out because they were not the layer's JSON.
    pub lines_left_out: usize,
    /// Files skipped, by name, with why: a link, not a regular file.
    pub skipped: Vec<(String, &'static str)>,
}

/// The lines of one log file under the rules, or why it was skipped.
fn redacted(path: &Path, left_out: &mut usize) -> Result<Vec<u8>, &'static str> {
    let file = match open_read(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err("missing"),
        Err(_) => return Err("not a regular file (a link is never followed)"),
    };
    let mut out = Vec::new();
    for line in BufReader::new(file).split(b'\n') {
        let Ok(line) = line else {
            return Err("unreadable");
        };
        match std::str::from_utf8(&line).ok().and_then(redact::line) {
            Some(kept) => {
                out.extend_from_slice(kept.as_bytes());
                out.push(b'\n');
            }
            None => *left_out += 1,
        }
    }
    Ok(out)
}

/// Builds a report from the logs of `slugs` (and the daemon's own) and `doctor` lines, under
/// `state_dir/reports/`. `stamp` names the file (`report-<stamp>.tar`).
///
/// # Errors
///
/// The reports directory or the archive cannot be written.
pub fn build(
    state_dir: &Path,
    slugs: &[String],
    doctor: &[String],
    stamp: u64,
) -> io::Result<Report> {
    let dir = state_dir.join(REPORTS_DIR);
    private_dir(&dir)?;
    let path = dir.join(format!("report-{stamp}.tar"));
    let mut report = Report {
        path: path.clone(),
        ..Report::default()
    };
    let mut tar = Tar::create(&path)?;
    let mut text = Vec::new();
    for line in doctor {
        let cut = line
            .char_indices()
            .take_while(|(at, _)| *at < MAX_DOCTOR_LINE)
            .map(|(_, c)| c);
        writeln!(text, "{}", cut.collect::<String>())?;
    }
    tar.add("doctor.txt", &text)?;
    report.entries.push(("doctor.txt".to_owned(), doctor.len()));
    let sources = slugs
        .iter()
        .map(|slug| (slug.as_str(), logs_dir(state_dir, Some(slug))))
        .chain(std::iter::once(("daemon", logs_dir(state_dir, None))));
    for (label, logs) in sources {
        for file in rotation(&logs, Limits::default()) {
            let Some(base) = file.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let name = format!("logs/{label}/{base}");
            match redacted(&file, &mut report.lines_left_out) {
                Ok(bytes) => {
                    let lines = bytes.iter().filter(|b| **b == b'\n').count();
                    tar.add(&name, &bytes)?;
                    report.entries.push((name, lines));
                }
                Err("missing") => {}
                Err(why) => report.skipped.push((name, why)),
            }
        }
    }
    tar.finish()?;
    Ok(report)
}
