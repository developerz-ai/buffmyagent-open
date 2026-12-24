//! The fuzz workflow's job timeout covers the minutes a run may ask for (review round 1, M4).
//! `minutes` is a choice, never free text, and the `fuzz` job's `timeout-minutes` is at least the
//! largest choice plus the time to build (toolchain, `cargo install cargo-fuzz`, the target).
//! And a cause that fails every night is one open issue, not one a night.

use std::fs;
use std::path::PathBuf;

/// Minutes a `fuzz` job spends before and after the fuzzing itself.
const SETUP_MINUTES: u64 = 25;

/// The `minutes` choices of a workflow's dispatch input, or why there are none.
fn minute_choices(workflow: &str) -> Result<Vec<u64>, String> {
    let lines: Vec<&str> = workflow.lines().collect();
    let start = lines
        .iter()
        .position(|line| line.trim() == "minutes:")
        .ok_or("no minutes input")?;
    let mut choice = false;
    let mut options = Vec::new();
    let mut in_options = false;
    for line in &lines[start + 1..] {
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();
        if indent <= 6 && !trimmed.is_empty() {
            break;
        }
        if trimmed == "type: choice" {
            choice = true;
        }
        if trimmed == "options:" {
            in_options = true;
            continue;
        }
        if in_options {
            match trimmed.strip_prefix("- ") {
                Some(value) => options.push(
                    value
                        .trim_matches('"')
                        .parse::<u64>()
                        .map_err(|_| format!("not a number: {value}"))?,
                ),
                None => in_options = false,
            }
        }
    }
    if !choice || options.is_empty() {
        return Err("minutes is free text: a dispatch can outrun the job's timeout".into());
    }
    Ok(options)
}

/// The `timeout-minutes` of the job named `job`.
fn job_timeout(workflow: &str, job: &str) -> Option<u64> {
    let header = format!("  {job}:");
    let lines: Vec<&str> = workflow.lines().collect();
    let start = lines.iter().position(|line| *line == header)?;
    lines[start + 1..]
        .iter()
        .take_while(|line| line.is_empty() || line.starts_with("    "))
        .find_map(|line| line.trim().strip_prefix("timeout-minutes:"))
        .and_then(|value| value.trim().parse().ok())
}

/// `Ok` when every choice fits the `fuzz` job's timeout.
fn budget(workflow: &str) -> Result<(), String> {
    let most = minute_choices(workflow)?.into_iter().max().unwrap_or(0);
    let timeout = job_timeout(workflow, "fuzz").ok_or("the fuzz job has no timeout")?;
    if most + SETUP_MINUTES > timeout {
        return Err(format!(
            "{most} minutes plus {SETUP_MINUTES} of setup outrun timeout-minutes {timeout}"
        ));
    }
    Ok(())
}

const PLANTED: &str = "on:
  workflow_dispatch:
    inputs:
      minutes:
        description: Minutes per target
        default: \"20\"
jobs:
  fuzz:
    runs-on: ubuntu-latest
    timeout-minutes: 75
";

#[test]
fn a_planted_free_text_or_oversized_minutes_input_is_found() {
    assert!(budget(PLANTED).is_err(), "free text");
    let oversized = PLANTED.replace(
        "        default: \"20\"\n",
        "        type: choice\n        default: \"20\"\n        options:\n          - \"20\"\n          - \"90\"\n",
    );
    assert!(budget(&oversized).unwrap_err().contains("90 minutes"));
    let fits = oversized.replace("- \"90\"", "- \"45\"");
    assert_eq!(budget(&fits), Ok(()));
}

#[test]
fn the_fuzz_workflow_timeout_covers_every_minutes_choice() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".github/workflows/fuzz.yml");
    let workflow = fs::read_to_string(path).unwrap_or_default();
    assert_eq!(budget(&workflow), Ok(()));
}

/// `Ok` when the report step looks for an open issue by the title it would open one with, comments
/// on the one it found, and that title names no day.
fn one_issue(workflow: &str) -> Result<(), String> {
    let title = workflow
        .lines()
        .find_map(|line| line.trim().strip_prefix("title=\""))
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or("the report has no title")?;
    if title.contains('$') {
        return Err(format!("a title of its own each night: {title}"));
    }
    if !workflow.contains(&format!("startswith(\"{title}\")")) {
        return Err(format!("no search for an open issue titled {title}"));
    }
    if !workflow.contains("gh issue comment \"$existing\"") {
        return Err("the issue it found gets no comment".into());
    }
    Ok(())
}

#[test]
fn a_planted_report_that_would_open_an_issue_a_night_is_found() {
    let dated = "          title=\"Fuzz failed: $(date -u +%Y-%m-%d)\"\n";
    assert!(one_issue(dated).unwrap_err().contains("each night"));
    let opened_blind = "          title=\"Fuzz failed\"\n";
    assert!(one_issue(opened_blind).unwrap_err().contains("no search"));
    let unused = format!("{opened_blind}  --jq 'startswith(\"Fuzz failed\")'\n");
    assert!(one_issue(&unused).unwrap_err().contains("no comment"));
    let commented = format!("{unused}  gh issue comment \"$existing\" --body b\n");
    assert_eq!(one_issue(&commented), Ok(()));
}

#[test]
fn a_failing_night_goes_to_the_one_open_issue() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".github/workflows/fuzz.yml");
    let workflow = fs::read_to_string(path).unwrap_or_default();
    assert_eq!(one_issue(&workflow), Ok(()));
}
